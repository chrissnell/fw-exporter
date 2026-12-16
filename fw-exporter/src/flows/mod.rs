//! The `flows` collector: conntrack accounting from periodic dumps plus
//! destroy events, published once per tick.

pub mod aggregate;
mod render;
pub mod state;

use crate::config::{self, Nets, WAN};
use crate::ct::{Conn, Counter};
use crate::metrics::Metric;
use crate::opts::Opts;
use state::Config;

pub const NAME: &str = "flows";

/// Why a record was emitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// A dump found the flow's counters grown; the flow is still open.
    Interim,
    /// The flow's destroy event. Normally its last record; a rare repeat
    /// report of the same entry can add a second one carrying only growth.
    Final,
}

/// One accounted delta of one flow. Deltas of a flow never overlap in time
/// or bytes, and sum to the flow's counters as far as they were observed.
#[derive(Clone, Copy, Debug)]
pub struct Record<'a> {
    /// The entry as the dump or destroy event reported it.
    pub conn: &'a Conn,
    /// Growth since the previous record, indexed by `ct::ORIG` / `ct::REPLY`.
    pub delta: [Counter; 2],
    /// Unix milliseconds. `start_ms` is the previous record's `end_ms`, or
    /// the flow's conntrack start (first sight if it has no timestamp).
    pub start_ms: u64,
    /// The dump time for interim records; the conntrack stop time (receipt
    /// time without one) for final records. Never before `start_ms`.
    pub end_ms: u64,
    pub end: End,
}

/// Receives every flow delta the accounting adds to its totals, for export
/// beyond Prometheus. Called on the flows thread only.
pub trait Sink: Send {
    /// Interim records arrive during a dump, only for flows that grew. Final
    /// records arrive whenever destroy events are read, between ticks too.
    fn record(&mut self, r: &Record<'_>);
    /// End of a tick, after the dump and sweep, at the dump's time.
    fn flush(&mut self, now_ms: u64);
    /// The sink's own metrics, published with the flow metrics.
    fn metrics(&self, out: &mut Vec<Metric>);
}

/// Reads the config files named in `o`. `--tags` and `--hosts` are optional:
/// without them marks are `unknown_0xNN` and hosts are their addresses.
/// `--nets` decides which end of a flow is the host, so `--host-metrics`
/// requires it; without it all traffic is attributed to the firewall.
pub fn config(o: &Opts) -> Result<Config, String> {
    let tags = o
        .tags
        .as_deref()
        .map(|p| config::load(p, config::parse_tags))
        .transpose()?;
    let hosts = o
        .hosts
        .as_deref()
        .map(|p| config::load(p, config::parse_hosts))
        .transpose()?;
    let nets = o
        .nets
        .as_deref()
        .map(|p| config::load(p, config::parse_nets))
        .transpose()?;
    if o.host_metrics && nets.as_ref().is_none_or(Nets::is_empty) {
        return Err("--host-metrics needs --nets with at least one network".into());
    }
    // Exported interfaces come from --nets; without a wan line the internet
    // side of every flow would be interface 0.
    if o.ipfix.is_some() && nets.as_ref().and_then(Nets::wan).is_none() {
        return Err(format!("--ipfix needs --nets with a {WAN} line"));
    }
    Ok(Config {
        tags: tags.unwrap_or_default(),
        hosts: hosts.unwrap_or_default(),
        nets: nets.unwrap_or_default(),
        host_metrics: o.host_metrics,
        interval: o.interval,
    })
}

#[cfg(target_os = "linux")]
pub use linux::ctor;

#[cfg(target_os = "linux")]
mod linux {
    use super::state::State;
    use super::{NAME, config};
    use crate::collector::Collector;
    use crate::ct::{self, Entry, Kind};
    use crate::ipfix::exporter::{Exporter, Interfaces};
    use crate::nl::Error;
    use crate::nl::consts::NFNLGRP_CONNTRACK_DESTROY;
    use crate::nl::msg::{Msg, Msgs};
    use crate::nl::socket::Socket;
    use crate::opts::Opts;
    use crate::registry::Registry;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    pub fn ctor(o: &Opts) -> Result<Option<Box<dyn Collector>>, String> {
        let mut state = State::new(config(o)?);
        if let Some(to) = o.ipfix {
            let ifs = Interfaces::new(state.nets());
            let x = Exporter::connect(to, o.ipfix_domain, ifs)
                .map_err(|e| format!("ipfix {to}: {e}"))?;
            state = state.with_sink(Box::new(x));
        }
        Ok(Some(Box::new(Flows {
            state,
            rcvbuf: o.rcvbuf,
            events: None,
            dump: None,
        })))
    }

    struct Flows {
        state: State,
        rcvbuf: usize,
        events: Option<Socket>,
        dump: Option<Socket>,
    }

    impl Collector for Flows {
        fn name(&self) -> &'static str {
            NAME
        }

        fn tick(&mut self, reg: &Registry) {
            let started = Instant::now();
            let r = self.collect().map(|()| self.state.metrics());
            reg.set(NAME, r, started);
        }

        /// Polls the destroy socket and a timerfd: events are settled as they
        /// arrive, and each timer expiry (or event loss) runs a tick.
        fn run(mut self: Box<Self>, reg: &Registry, period: Duration) -> ! {
            warn_events_sysctl();
            let timer = loop {
                match Timer::new(period) {
                    Ok(t) => break t,
                    Err(e) => {
                        reg.set(NAME, Err(format!("timerfd: {e}")), Instant::now());
                        thread::sleep(period);
                    }
                }
            };
            self.tick(reg);
            loop {
                let events = self.events.as_ref().map_or(-1, AsRawFd::as_raw_fd);
                let [ev, tm] = poll2(events, timer.fd()).unwrap_or_else(|e| panic!("poll: {e}"));
                let mut due = false;
                if ev {
                    match self.drain() {
                        Ok(lost) => due |= lost,
                        Err(e) => {
                            // Reopened, and the error reported, by the next tick.
                            eprintln!("flows: event socket: {e}");
                            self.events = None;
                            due = true;
                        }
                    }
                }
                if tm {
                    timer.ack();
                    due = true;
                }
                if due {
                    self.tick(reg);
                }
            }
        }
    }

    impl Flows {
        /// Dump, drain the destroys that raced it, sweep.
        fn collect(&mut self) -> Result<(), String> {
            if self.events.is_none() {
                // Subscribed before dumping, so no destroy falls in between.
                let s = Socket::open(&[NFNLGRP_CONNTRACK_DESTROY], Some(self.rcvbuf))
                    .map_err(|e| format!("event socket: {e}"))?;
                self.events = Some(s);
            }
            let dump = match &mut self.dump {
                Some(d) => d,
                None => self
                    .dump
                    .insert(Socket::open(&[], None).map_err(|e| format!("dump socket: {e}"))?),
            };
            let now = now_ms();
            let st = &mut self.state;
            st.begin_dump();
            let r = dump.ct_dump(|m| match ct::decode(&m) {
                Ok((_, Entry::V4(c))) => st.dumped(&c, now),
                Ok((_, Entry::Ipv6)) => st.ipv6_skipped(),
                Ok((_, Entry::Other(_))) => {}
                Err(_) => st.decode_error(),
            });
            if let Err(e) = r {
                st.abort_dump(now);
                self.dump = None;
                return Err(format!("dump: {e}"));
            }
            // Loss here needs no second dump: this one is current.
            if let Err(e) = self.drain() {
                self.events = None;
                self.state.abort_dump(now);
                return Err(format!("event socket: {e}"));
            }
            self.state.finish_dump(now);
            Ok(())
        }

        /// Settles every queued destroy. Returns whether events were lost.
        fn drain(&mut self) -> Result<bool, Error> {
            let Some(events) = &mut self.events else {
                return Ok(false);
            };
            let st = &mut self.state;
            let mut lost = false;
            loop {
                match events.try_recv() {
                    Ok(Some(dgram)) => {
                        let now = now_ms();
                        for m in Msgs::new(dgram) {
                            match m {
                                Ok(Msg::Data(m)) => match ct::decode(&m) {
                                    Ok((Kind::Destroy, Entry::V4(c))) => st.destroyed(&c, now),
                                    Ok((_, Entry::Ipv6)) => st.ipv6_skipped(),
                                    Ok(_) => {}
                                    Err(_) => st.decode_error(),
                                },
                                Ok(_) => {}
                                Err(Error::Lost) => {
                                    st.events_lost();
                                    lost = true;
                                }
                                Err(_) => {
                                    st.decode_error();
                                    break;
                                }
                            }
                        }
                    }
                    Ok(None) => return Ok(lost),
                    // A datagram too big for the buffer is lost events too.
                    Err(Error::Lost | Error::Truncated(_)) => {
                        st.events_lost();
                        lost = true;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }

    /// With the default autodetect mode (2), entries created while no
    /// listener exists never report their destroy, so every restart leaves
    /// a generation of flows that can only vanish.
    fn warn_events_sysctl() {
        const P: &str = "/proc/sys/net/netfilter/nf_conntrack_events";
        if let Ok(v) = std::fs::read_to_string(P)
            && v.trim() != "1"
        {
            eprintln!(
                "flows: {P} is {}; set it to 1 so every flow reports its end",
                v.trim()
            );
        }
    }

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64)
    }

    /// A periodic `CLOCK_MONOTONIC` timerfd.
    struct Timer(OwnedFd);

    impl Timer {
        fn new(period: Duration) -> io::Result<Timer> {
            // SAFETY: plain syscall; the fd is owned on success.
            let fd = unsafe {
                libc::timerfd_create(
                    libc::CLOCK_MONOTONIC,
                    libc::TFD_CLOEXEC | libc::TFD_NONBLOCK,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fd` is a new descriptor nothing else owns.
            let t = Timer(unsafe { OwnedFd::from_raw_fd(fd) });
            let ts = libc::timespec {
                tv_sec: period.as_secs().try_into().unwrap_or(libc::c_long::MAX),
                tv_nsec: period.subsec_nanos().into(),
            };
            let spec = libc::itimerspec {
                it_interval: ts,
                it_value: ts,
            };
            // SAFETY: valid fd and itimerspec; the old value isn't wanted.
            if unsafe { libc::timerfd_settime(fd, 0, &spec, std::ptr::null_mut()) } < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(t)
        }

        fn fd(&self) -> RawFd {
            self.0.as_raw_fd()
        }

        /// Clears the expiry count. Missed expiries collapse into one tick.
        fn ack(&self) {
            let mut n = 0u64;
            // SAFETY: reads at most 8 bytes into `n`. EAGAIN (already read) is harmless.
            unsafe { libc::read(self.fd(), (&raw mut n).cast(), size_of::<u64>()) };
        }
    }

    /// Waits until either fd is readable; a negative fd is ignored.
    fn poll2(a: RawFd, b: RawFd) -> io::Result<[bool; 2]> {
        let mut fds = [a, b].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        loop {
            // SAFETY: two valid pollfds.
            if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } >= 0 {
                // POLLERR (ENOBUFS) also needs a read to be reported.
                return Ok(fds.map(|p| p.revents != 0));
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
}
