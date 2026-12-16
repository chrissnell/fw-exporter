//! The IPFIX flow sink: maps accounted flow deltas to records and sends them
//! as UDP datagrams to one collector.

use super::{Counters, Encoder, Flow, Iface, Record, Span, Tuple};
use crate::config::Nets;
use crate::ct::{self, Counter};
use crate::flows::{self, End, Sink};
use crate::metrics::Metric;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// RFC 7011 §8.4: over UDP the template is resent periodically, so a
/// collector that restarts or lost it learns it again.
pub const TEMPLATE_REFRESH: Duration = Duration::from_secs(30);

const PROTO_ICMP: u8 = 1;

/// Where finished messages go: one datagram each, sent whole or not at all.
pub trait Transport: Send {
    fn send(&mut self, msg: &[u8]) -> io::Result<()>;
}

impl Transport for UdpSocket {
    fn send(&mut self, msg: &[u8]) -> io::Result<()> {
        UdpSocket::send(self, msg).map(drop)
    }
}

/// Exported interfaces by address: the `--nets` interface containing it, or
/// the WAN for anything outside every internal net.
#[derive(Clone, Debug)]
pub struct Interfaces {
    nets: Nets,
    wan: Iface,
}

impl Interfaces {
    /// Without a `wan` line the internet side is interface 0;
    /// `flows::config` refuses `--ipfix` in that case.
    pub fn new(nets: &Nets) -> Self {
        Interfaces {
            wan: nets.wan().map(iface).unwrap_or_default(),
            nets: nets.clone(),
        }
    }

    pub fn of(&self, a: Ipv4Addr) -> Iface {
        self.nets.internal(a).map_or(self.wan, iface)
    }
}

fn iface(n: &crate::config::Net) -> Iface {
    Iface {
        index: n.ifindex,
        vlan: n.vlan,
    }
}

/// The client → server and server → client records of one flow delta. A
/// direction that did not move since the previous record has none.
///
/// ICMP follows the NetFlow convention (and IPFIX `icmpTypeCodeIPv4`):
/// source port 0, destination port `type << 8 | code` of that direction's
/// packets, NAT ports 0. The echo identifier is not exported: it is no
/// port, and NAT may rewrite it.
pub fn records(ifs: &Interfaces, r: &flows::Record<'_>) -> [Option<Record>; 2] {
    let c = r.conn;
    let proto = c.orig.proto;
    let flow = Flow {
        proto,
        orig: tuple(&c.orig),
        reply: tuple(&c.reply),
        client: ifs.of(c.orig.src),
        server: ifs.of(c.reply.src),
    };
    let span = match r.end {
        End::Interim => Span::interim(r.start_ms, r.end_ms),
        End::Final => Span::closed(r.start_ms, r.end_ms, proto),
    };
    let d = r.delta;
    let mut recs = flow.records(counters(d[ct::ORIG]), counters(d[ct::REPLY]), span);
    if proto == PROTO_ICMP {
        for (rec, t) in recs.iter_mut().zip([&c.orig, &c.reply]) {
            rec.sport = 0;
            rec.dport = t.dport;
            rec.nat_sport = 0;
            rec.nat_dport = 0;
        }
    }
    let [o, p] = recs;
    let moved = |c: Counter| c.packets != 0 || c.bytes != 0;
    [
        moved(d[ct::ORIG]).then_some(o),
        moved(d[ct::REPLY]).then_some(p),
    ]
}

fn tuple(t: &ct::Tuple) -> Tuple {
    Tuple {
        src: t.src,
        dst: t.dst,
        sport: t.sport,
        dport: t.dport,
    }
}

fn counters(c: Counter) -> Counters {
    Counters {
        octets: c.bytes,
        packets: c.packets,
    }
}

#[derive(Default)]
struct Stats {
    records: u64,
    errors: u64,
    templates: u64,
}

/// Sends records to one collector. Messages go out when full and at the end
/// of each tick; the template leads the first message, then one every
/// [`TEMPLATE_REFRESH`]. Sends never block: a datagram the socket refuses
/// (`EAGAIN`, or `ECONNREFUSED` reported from an earlier ICMP unreachable)
/// is counted and dropped, and shows as a sequence gap at the collector.
pub struct Exporter<T = UdpSocket, C = fn() -> Instant> {
    out: T,
    /// Monotonic time, for the template schedule only.
    clock: C,
    ifs: Interfaces,
    enc: Encoder,
    /// When the next message should carry the template.
    template_at: Instant,
    /// Whether the message being built carries the template.
    has_template: bool,
    /// Whether the last send failed, so a failing collector logs once.
    failing: bool,
    stats: Stats,
}

impl Exporter {
    /// A non-blocking UDP socket connected to `to`.
    pub fn connect(to: SocketAddr, domain: u32, ifs: Interfaces) -> io::Result<Self> {
        let any: SocketAddr = match to {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let sock = UdpSocket::bind(any)?;
        sock.connect(to)?;
        sock.set_nonblocking(true)?;
        Ok(Exporter::new(sock, Instant::now, domain, ifs))
    }
}

impl<T: Transport, C: FnMut() -> Instant> Exporter<T, C> {
    pub fn new(out: T, mut clock: C, domain: u32, ifs: Interfaces) -> Self {
        Exporter {
            template_at: clock(),
            out,
            clock,
            ifs,
            enc: Encoder::new(domain),
            has_template: false,
            failing: false,
            stats: Stats::default(),
        }
    }

    fn push(&mut self, r: &Record) {
        if self.enc.is_empty() {
            self.template_if_due();
        }
        if self.enc.push(r).is_err() {
            self.send();
            self.template_if_due();
            self.enc
                .push(r)
                .expect("a record fits a fresh message, template included");
        }
    }

    /// Only on an empty message, where the template always fits.
    fn template_if_due(&mut self) {
        if (self.clock)() >= self.template_at {
            self.enc
                .push_template()
                .expect("the template fits an empty message");
            self.has_template = true;
        }
    }

    fn send(&mut self) {
        let records = self.enc.records();
        let Some(msg) = self.enc.finish(unix_secs()) else {
            return;
        };
        match self.out.send(msg) {
            Ok(()) => {
                self.stats.records += u64::from(records);
                if self.has_template {
                    self.stats.templates += 1;
                    self.template_at = (self.clock)() + TEMPLATE_REFRESH;
                }
                self.failing = false;
            }
            // A lost template stays due for the next message.
            Err(e) => {
                self.stats.errors += 1;
                if !self.failing {
                    eprintln!("ipfix: send: {e}");
                    self.failing = true;
                }
            }
        }
        self.has_template = false;
    }
}

impl<T: Transport, C: FnMut() -> Instant + Send> Sink for Exporter<T, C> {
    fn record(&mut self, r: &flows::Record<'_>) {
        for rec in records(&self.ifs, r).iter().flatten() {
            self.push(rec);
        }
    }

    /// Sends what the tick produced; on a quiet tick a due template goes
    /// out alone, so the collector holds it before the next records.
    fn flush(&mut self, _now_ms: u64) {
        if self.enc.is_empty() {
            self.template_if_due();
        }
        self.send();
    }

    fn metrics(&self, out: &mut Vec<Metric>) {
        let s = &self.stats;
        out.extend([
            Metric::counter(
                "fw_ipfix_records_total",
                "IPFIX data records in datagrams handed to the network",
            )
            .with(&[], s.records as f64),
            Metric::counter(
                "fw_ipfix_send_errors_total",
                "IPFIX datagrams dropped because the send failed",
            )
            .with(&[], s.errors as f64),
            Metric::counter(
                "fw_ipfix_templates_sent_total",
                "IPFIX template sets in datagrams handed to the network",
            )
            .with(&[], s.templates as f64),
        ]);
    }
}

fn unix_secs() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as u32)
}
