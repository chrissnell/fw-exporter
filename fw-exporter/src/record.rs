//! `--record DIR`: captures raw ctnetlink datagrams for test fixtures.
//!
//! Writes `DIR/dump.bin`, every datagram of one IPv4 conntrack dump, and
//! `DIR/events.bin`, the destroy events received over `duration`. Each file is
//! the datagrams back to back, so `nl::msg::Msgs` reads it whole.

use std::path::Path;
use std::time::Duration;

#[cfg(not(target_os = "linux"))]
pub fn run(_dir: &Path, _duration: Duration, _rcvbuf: usize) -> Result<(), String> {
    Err("--record needs Linux".into())
}

#[cfg(target_os = "linux")]
pub fn run(dir: &Path, duration: Duration, rcvbuf: usize) -> Result<(), String> {
    use crate::nl::consts::NFNLGRP_CONNTRACK_DESTROY;
    use crate::nl::msg::{Msg, Msgs};
    use crate::nl::socket::Socket;
    use crate::nl::{Error, align};
    use std::fs::File;
    use std::io::{BufWriter, Write};
    use std::os::fd::AsRawFd;
    use std::time::Instant;

    fn create(dir: &Path, name: &str) -> Result<BufWriter<File>, String> {
        let p = dir.join(name);
        File::create(&p)
            .map(BufWriter::new)
            .map_err(|e| format!("{}: {e}", p.display()))
    }
    fn put(w: &mut impl Write, dgram: &[u8]) -> Result<(), String> {
        let pad = [0u8; 3];
        w.write_all(dgram)
            .and_then(|()| w.write_all(&pad[..align(dgram.len()) - dgram.len()]))
            .map_err(|e| e.to_string())
    }

    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut dump_file = create(dir, "dump.bin")?;
    let mut events_file = create(dir, "events.bin")?;

    // Subscribe first so no destroy between the dump and the window is missed.
    let mut events = Socket::open(&[NFNLGRP_CONNTRACK_DESTROY], Some(rcvbuf))
        .map_err(|e| format!("event socket: {e}"))?;
    let mut dump = Socket::open(&[], None).map_err(|e| format!("dump socket: {e}"))?;

    let seq = dump.start_ct_dump().map_err(|e| e.to_string())?;
    let mut entries = 0usize;
    'dump: loop {
        let dgram = dump.recv().map_err(|e| e.to_string())?;
        put(&mut dump_file, dgram)?;
        for m in Msgs::new(dgram) {
            match m.map_err(|e| e.to_string())? {
                Msg::Data(m) if m.seq == seq => entries += 1,
                Msg::Done { seq: s } if s == seq => break 'dump,
                _ => {}
            }
        }
    }
    dump_file.flush().map_err(|e| e.to_string())?;
    eprintln!("dump: {entries} entries");

    let (mut destroys, mut lost) = (0usize, 0usize);
    let end = Instant::now() + duration;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let mut pfd = libc::pollfd {
            fd: events.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = libc::c_int::try_from(left.as_millis().max(1)).unwrap_or(libc::c_int::MAX);
        // SAFETY: one valid pollfd.
        if unsafe { libc::poll(&mut pfd, 1, ms) } < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("poll: {e}"));
        }
        loop {
            match events.try_recv() {
                Ok(Some(dgram)) => {
                    destroys += Msgs::new(dgram).count();
                    put(&mut events_file, dgram)?;
                }
                Ok(None) => break,
                Err(Error::Lost) => lost += 1,
                Err(e) => return Err(e.to_string()),
            }
        }
    }
    events_file.flush().map_err(|e| e.to_string())?;
    eprintln!(
        "events: {destroys} destroys over {}s, {lost} overruns; wrote {}",
        duration.as_secs(),
        dir.display()
    );
    Ok(())
}
