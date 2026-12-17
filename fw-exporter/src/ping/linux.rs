use super::{Kind, Report, Resolved, Stats, Target, bounds, icmp, route};
use crate::collector::Collector;
use crate::opts::Opts;
use crate::registry::Registry;
use std::collections::VecDeque;
use std::ffi::CString;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const NAME: &str = "ping";

pub fn ctor(o: &Opts) -> Result<Option<Box<dyn Collector>>, String> {
    if o.ping.is_empty() {
        return Ok(None);
    }
    let bounds = bounds(o.ping_timeout.as_secs_f64());
    // Distinguishes our replies from other pingers' and probes from each other.
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
        ^ (u64::from(std::process::id()) << 32);
    let probes = o
        .ping
        .iter()
        .enumerate()
        .map(|(i, t)| Probe {
            target: t.clone(),
            token: seed
                .wrapping_add(i as u64)
                .wrapping_mul(0x9e37_79b9_7f4a_7c15),
            sock: None,
            sock_err: None,
            dest: None,
            err: None,
            seq: 0,
            pending: VecDeque::new(),
            stats: Stats::new(bounds),
        })
        .collect();
    Ok(Some(Box::new(Ping {
        probes,
        interval: o.ping_interval,
        timeout: o.ping_timeout,
        id: std::process::id() as u16,
    })))
}

struct Ping {
    probes: Vec<Probe>,
    interval: Duration,
    timeout: Duration,
    /// Echo identifier on raw sockets; ping sockets replace it.
    id: u16,
}

struct Probe {
    target: Target,
    token: u64,
    sock: Option<Sock>,
    /// Socket creation failure: a setup problem, so the collector reports down.
    sock_err: Option<String>,
    dest: Option<Resolved>,
    /// Last resolve or send error, logged on change; these count as loss.
    err: Option<String>,
    seq: u16,
    /// Unanswered requests, oldest first.
    pending: VecDeque<Pending>,
    stats: Stats,
}

struct Pending {
    seq: u16,
    addr: IpAddr,
    sent: Instant,
}

impl Collector for Ping {
    fn name(&self) -> &'static str {
        NAME
    }

    /// One request per target, waiting up to the timeout for the replies.
    fn tick(&mut self, reg: &Registry) {
        let started = Instant::now();
        self.send_all();
        let deadline = Instant::now() + self.timeout;
        while Instant::now() < deadline && self.probes.iter().any(|p| !p.pending.is_empty()) {
            self.wait(deadline);
        }
        self.expire(deadline);
        self.publish(reg, started);
    }

    fn run(mut self: Box<Self>, reg: &Registry, period: Duration) -> ! {
        let start = Instant::now();
        let mut next_send = start;
        let mut next_pub = start + period;
        loop {
            let now = Instant::now();
            if now >= next_send {
                self.send_all();
                next_send = advance(next_send, self.interval, now);
            }
            self.expire(now);
            if now >= next_pub {
                self.publish(reg, now);
                next_pub = advance(next_pub, period, now);
            }
            let expiry = self
                .probes
                .iter()
                .filter_map(|p| p.pending.front())
                .map(|q| q.sent + self.timeout)
                .min();
            let deadline = expiry.map_or(next_send, |e| e.min(next_send)).min(next_pub);
            self.wait(deadline);
        }
    }
}

/// The next slot on a fixed schedule; after an overrun, start from now
/// instead of bursting to catch up.
fn advance(next: Instant, step: Duration, now: Instant) -> Instant {
    let n = next + step;
    if n < now { now + step } else { n }
}

impl Ping {
    fn send_all(&mut self) {
        for p in &mut self.probes {
            p.send(self.id);
        }
    }

    fn expire(&mut self, now: Instant) {
        for p in &mut self.probes {
            while p
                .pending
                .front()
                .is_some_and(|q| q.sent + self.timeout <= now)
            {
                p.pending.pop_front();
                p.stats.lost();
            }
        }
    }

    fn publish(&mut self, reg: &Registry, started: Instant) {
        let errs: Vec<String> = self
            .probes
            .iter()
            .filter_map(|p| Some(format!("{}: {}", p.target.label, p.sock_err.as_ref()?)))
            .collect();
        let mut r = Report::default();
        for p in &mut self.probes {
            r.add(&p.target.label, p.dest.as_ref(), &mut p.stats);
        }
        let result = if errs.is_empty() {
            Ok(r.finish())
        } else {
            Err(errs.join("; "))
        };
        reg.set(NAME, result, started);
    }

    /// Polls every socket until one is readable or `deadline`, and handles replies.
    fn wait(&mut self, deadline: Instant) {
        let ms = deadline
            .saturating_duration_since(Instant::now())
            .as_micros()
            .div_ceil(1000)
            .min(i32::MAX as u128) as i32;
        let mut fds: Vec<libc::pollfd> = self
            .probes
            .iter()
            .filter_map(|p| p.sock.as_ref())
            .map(|s| libc::pollfd {
                fd: s.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        // SAFETY: `fds` holds `fds.len()` pollfds; poll with none just sleeps.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
        if n <= 0 {
            return;
        }
        let ready = |fd| fds.iter().any(|f| f.fd == fd && f.revents != 0);
        let mut buf = [0u8; 2048];
        for p in &mut self.probes {
            if p.sock.as_ref().is_some_and(|s| ready(s.fd.as_raw_fd())) {
                p.receive(&mut buf);
            }
        }
    }
}

impl Probe {
    fn send(&mut self, id: u16) {
        let dest = match resolve(&self.target.kind) {
            Ok(d) => d,
            Err(e) => {
                self.dest = None;
                self.fail(e);
                return;
            }
        };
        let v6 = dest.addr.is_ipv6();
        if self.sock.as_ref().is_none_or(|s| s.v6 != v6) {
            match Sock::open(v6) {
                Ok(s) => {
                    self.sock = Some(s);
                    self.sock_err = None;
                }
                Err(e) => {
                    self.sock = None;
                    self.sock_err = Some(e);
                    return;
                }
            }
        }
        let sock = self.sock.as_ref().expect("opened above");
        self.seq = self.seq.wrapping_add(1);
        let pkt = icmp::echo_request(v6, id, self.seq, self.token);
        let now = Instant::now();
        let sent = sock.send_to(&pkt, &dest);
        let addr = dest.addr;
        self.dest = Some(dest);
        match sent {
            Ok(()) => {
                self.stats.sent();
                self.pending.push_back(Pending {
                    seq: self.seq,
                    addr,
                    sent: now,
                });
                if self.err.take().is_some() {
                    eprintln!("ping {}: recovered", self.target.label);
                }
            }
            Err(e) => self.fail(format!("send to {addr}: {e}")),
        }
    }

    /// A request that never left: counted as sent and lost.
    fn fail(&mut self, e: String) {
        self.stats.sent();
        self.stats.lost();
        if self.err.as_ref() != Some(&e) {
            eprintln!("ping {}: {e}", self.target.label);
            self.err = Some(e);
        }
    }

    /// Drains the socket, matching replies to pending requests.
    fn receive(&mut self, buf: &mut [u8]) {
        let Some(sock) = &self.sock else { return };
        while let Some((n, src)) = sock.recv_from(buf) {
            let now = Instant::now();
            let pkt = &buf[..n];
            let pkt = if sock.raw && !sock.v6 {
                match icmp::strip_ipv4(pkt) {
                    Some(p) => p,
                    None => continue,
                }
            } else {
                pkt
            };
            let Some(seq) = icmp::echo_reply_seq(pkt, sock.v6, self.token) else {
                continue;
            };
            // Late (already counted lost) and duplicate replies don't match.
            if let Some(i) = self
                .pending
                .iter()
                .position(|q| q.seq == seq && q.addr == src)
            {
                let q = self.pending.remove(i).expect("index from position");
                self.stats.reply((now - q.sent).as_secs_f64());
            }
        }
    }
}

fn resolve(kind: &Kind) -> Result<Resolved, String> {
    match kind {
        Kind::Gateway4 => {
            let f = "/proc/net/route";
            let text = std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?;
            let (gw, iface) =
                route::default_v4(&text).ok_or("no IPv4 default route via a gateway")?;
            Ok(Resolved {
                addr: gw.into(),
                scope_id: 0,
                iface,
            })
        }
        Kind::Gateway6 => {
            let f = "/proc/net/ipv6_route";
            let text = std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?;
            let (gw, iface) =
                route::default_v6(&text).ok_or("no IPv6 default route via a gateway")?;
            let scope_id = if gw.is_unicast_link_local() {
                if_index(&iface)?
            } else {
                0
            };
            Ok(Resolved {
                addr: gw.into(),
                scope_id,
                iface,
            })
        }
        Kind::Addr { addr, scope } => {
            let (scope_id, iface) = match scope {
                Some(i) => (if_index(i)?, i.clone()),
                None => (0, String::new()),
            };
            Ok(Resolved {
                addr: *addr,
                scope_id,
                iface,
            })
        }
    }
}

fn if_index(name: &str) -> Result<u32, String> {
    let c = CString::new(name).map_err(|_| format!("bad interface name {name:?}"))?;
    // SAFETY: `c` is a NUL-terminated string.
    match unsafe { libc::if_nametoindex(c.as_ptr()) } {
        0 => Err(format!("interface {name}: {}", io::Error::last_os_error())),
        i => Ok(i),
    }
}

struct Sock {
    fd: OwnedFd,
    v6: bool,
    /// SOCK_RAW: IPv4 replies arrive with their IP header.
    raw: bool,
}

impl Sock {
    /// A ping socket (SOCK_DGRAM), allowed by `net.ipv4.ping_group_range`,
    /// else a raw socket, which needs CAP_NET_RAW.
    fn open(v6: bool) -> Result<Sock, String> {
        let (family, proto) = if v6 {
            (libc::AF_INET6, libc::IPPROTO_ICMPV6)
        } else {
            (libc::AF_INET, libc::IPPROTO_ICMP)
        };
        let open = |ty| {
            // SAFETY: plain syscall; the result is checked before use.
            let fd = unsafe {
                libc::socket(family, ty | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, proto)
            };
            if fd < 0 {
                Err(io::Error::last_os_error())
            } else {
                // SAFETY: `fd` is a fresh descriptor that nothing else owns.
                Ok(unsafe { OwnedFd::from_raw_fd(fd) })
            }
        };
        let (fd, raw) = match open(libc::SOCK_DGRAM) {
            Ok(fd) => (fd, false),
            Err(e) if e.raw_os_error() == Some(libc::EACCES) => match open(libc::SOCK_RAW) {
                Ok(fd) => (fd, true),
                Err(e) => {
                    return Err(format!(
                        "ICMP socket: {e} (needs CAP_NET_RAW, or a group in \
                         net.ipv4.ping_group_range)"
                    ));
                }
            },
            Err(e) => return Err(format!("ICMP socket: {e}")),
        };
        Ok(Sock { fd, v6, raw })
    }

    fn send_to(&self, pkt: &[u8], dest: &Resolved) -> io::Result<()> {
        // SAFETY: sockaddr_storage is plain data; all-zero is valid.
        let mut ss: libc::sockaddr_storage = unsafe { zeroed() };
        let len = match dest.addr {
            IpAddr::V4(a) => {
                // SAFETY: sockaddr_storage is large and aligned enough for any sockaddr.
                let sin = unsafe { &mut *(&raw mut ss).cast::<libc::sockaddr_in>() };
                sin.sin_family = libc::AF_INET as libc::sa_family_t;
                sin.sin_addr.s_addr = u32::from_ne_bytes(a.octets());
                size_of::<libc::sockaddr_in>()
            }
            IpAddr::V6(a) => {
                // SAFETY: as above.
                let sin6 = unsafe { &mut *(&raw mut ss).cast::<libc::sockaddr_in6>() };
                sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sin6.sin6_addr.s6_addr = a.octets();
                sin6.sin6_scope_id = dest.scope_id;
                size_of::<libc::sockaddr_in6>()
            }
        };
        loop {
            // SAFETY: `pkt` and `ss` are valid for the lengths passed.
            let n = unsafe {
                libc::sendto(
                    self.fd.as_raw_fd(),
                    pkt.as_ptr().cast(),
                    pkt.len(),
                    0,
                    (&raw const ss).cast(),
                    len as libc::socklen_t,
                )
            };
            if n >= 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }

    /// The next queued datagram's length and source, or `None` once the
    /// queue is empty. Receive errors (ICMP errors queued on the socket) are
    /// skipped; the request simply times out.
    fn recv_from(&self, buf: &mut [u8]) -> Option<(usize, IpAddr)> {
        let mut spins = 0;
        loop {
            // SAFETY: as in send_to.
            let mut ss: libc::sockaddr_storage = unsafe { zeroed() };
            let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            // SAFETY: `buf` and `ss` are valid for the lengths passed.
            let n = unsafe {
                libc::recvfrom(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                    (&raw mut ss).cast(),
                    &mut len,
                )
            };
            if n < 0 {
                match io::Error::last_os_error().raw_os_error() {
                    Some(libc::EAGAIN) => return None,
                    // Pending socket errors are reported one per call.
                    _ if spins < 64 => {
                        spins += 1;
                        continue;
                    }
                    _ => return None,
                }
            }
            let src = match i32::from(ss.ss_family) {
                libc::AF_INET => {
                    // SAFETY: the kernel wrote a sockaddr_in.
                    let sin = unsafe { &*(&raw const ss).cast::<libc::sockaddr_in>() };
                    IpAddr::V4(Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes()))
                }
                libc::AF_INET6 => {
                    // SAFETY: the kernel wrote a sockaddr_in6.
                    let sin6 = unsafe { &*(&raw const ss).cast::<libc::sockaddr_in6>() };
                    IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr))
                }
                _ => continue,
            };
            return Some((n as usize, src));
        }
    }
}
