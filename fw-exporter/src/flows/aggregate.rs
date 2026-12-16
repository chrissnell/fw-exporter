//! Dense aggregates: tags and hosts are small integer indexes, so totals are
//! `Vec` lookups. Every label string is built once, when its index is made.

use crate::config::Nets;
use crate::ct::{Conn, Counter};
use crate::metrics::Histogram;
use crate::nl::consts::{IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP, IPS_ASSURED, IPS_SEEN_REPLY};
use std::collections::HashMap;
use std::net::Ipv4Addr;

pub type TagIdx = u8;
pub type HostIdx = u16;

pub const DURATION_BOUNDS: &[f64] = &[1.0, 5.0, 30.0, 60.0, 300.0, 900.0, 3600.0, 14400.0, 86400.0];

/// Conntrack mark to tag index. Marks not in the tags file get
/// `unknown_0xNN` on first sight; marks above 0xff, which the ruleset never
/// sets, share `unknown_other`. That bounds the labels to the `u8` index
/// space; only if every small mark is in use does `unknown_other` fold into
/// the last slot.
pub struct Tags {
    by_mark: [Option<TagIdx>; 256],
    other: Option<TagIdx>,
    names: Vec<String>,
}

const UNTAGGED: &str = "untagged";
const UNKNOWN_OTHER: &str = "unknown_other";

impl Tags {
    /// Mark 0 is `untagged` unless the file names it.
    pub fn new(known: &[(u8, String)]) -> Self {
        let mut t = Tags {
            by_mark: [None; 256],
            other: None,
            names: Vec::new(),
        };
        if !known.iter().any(|&(m, _)| m == 0) {
            t.push(0, UNTAGGED.into());
        }
        let mut known = known.to_vec();
        known.sort_by_key(|&(m, _)| m);
        for (m, name) in known {
            t.push(m, name);
        }
        t
    }

    fn push(&mut self, mark: u8, name: String) -> TagIdx {
        let i = self.names.len() as TagIdx;
        self.names.push(name);
        self.by_mark[usize::from(mark)] = Some(i);
        i
    }

    pub fn index(&mut self, mark: u32) -> TagIdx {
        match u8::try_from(mark) {
            Ok(m) => match self.by_mark[usize::from(m)] {
                Some(i) => i,
                // 256 distinct small marks fill the u8 index space exactly.
                None if self.names.len() < 256 => self.push(m, format!("unknown_{m:#04x}")),
                None => self.other(),
            },
            Err(_) => self.other(),
        }
    }

    fn other(&mut self) -> TagIdx {
        if let Some(i) = self.other {
            return i;
        }
        let i = if self.names.len() < 256 {
            let i = self.names.len() as TagIdx;
            self.names.push(UNKNOWN_OTHER.into());
            i
        } else {
            TagIdx::MAX
        };
        self.other = Some(i);
        i
    }

    pub fn names(&self) -> &[String] {
        &self.names
    }
}

/// Interned hosts. Index 0 is the firewall itself.
pub struct Hosts {
    nets: Nets,
    names: Vec<String>,
    net_of: Vec<u8>,
    net_names: Vec<String>,
    by_addr: HashMap<Ipv4Addr, HostIdx>,
    overflow: Option<HostIdx>,
}

pub const BERMUDA: HostIdx = 0;
/// Bounds hosts learnt from traffic (`host="<ip>"`) if a net is large.
pub const MAX_HOSTS: usize = 4096;

const NET_SELF: u8 = 0;
const NET_OTHER: u8 = 1;

impl Hosts {
    pub fn new(reserved: &[(Ipv4Addr, String)], nets: Nets) -> Self {
        let mut net_names = vec!["self".to_owned(), "other".to_owned()];
        for n in nets.iter() {
            if !net_names.contains(&n.name) {
                net_names.push(n.name.clone());
            }
        }
        let mut h = Hosts {
            nets,
            names: vec!["bermuda".into()],
            net_of: vec![NET_SELF],
            net_names,
            by_addr: HashMap::new(),
            overflow: None,
        };
        for (a, name) in reserved {
            h.add(*a, name.clone());
        }
        h
    }

    fn add(&mut self, a: Ipv4Addr, name: String) -> HostIdx {
        let net = match self.nets.internal(a) {
            Some(n) => self
                .net_names
                .iter()
                .position(|x| *x == n.name)
                .unwrap_or(1) as u8,
            None => NET_OTHER,
        };
        let i = self.names.len() as HostIdx;
        self.names.push(name);
        self.net_of.push(net);
        self.by_addr.insert(a, i);
        i
    }

    /// The internal end of the flow: `orig.src` for SNAT, hairpin and
    /// internal traffic, `reply.src` for DNAT port forwards. Unmarked flows
    /// (to and from the firewall) and flows with no internal end are the
    /// firewall's own.
    pub fn attribute(&mut self, c: &Conn) -> HostIdx {
        if c.mark == 0 {
            return BERMUDA;
        }
        let a = if self.nets.internal(c.orig.src).is_some() {
            c.orig.src
        } else if self.nets.internal(c.reply.src).is_some() {
            c.reply.src
        } else {
            return BERMUDA;
        };
        match self.by_addr.get(&a) {
            Some(&i) => i,
            None if self.names.len() < MAX_HOSTS => self.add(a, a.to_string()),
            None => *self.overflow.get_or_insert_with(|| {
                self.names.push("other".into());
                self.net_of.push(NET_OTHER);
                (self.names.len() - 1) as HostIdx
            }),
        }
    }

    pub fn name(&self, h: HostIdx) -> &str {
        &self.names[usize::from(h)]
    }

    pub fn net(&self, h: HostIdx) -> &str {
        &self.net_names[usize::from(self.net_of[usize::from(h)])]
    }

    pub fn nets(&self) -> &Nets {
        &self.nets
    }
}

/// Lifetime totals for one tag.
pub struct TagTotals {
    /// Indexed by `ct::ORIG` / `ct::REPLY`.
    pub ctr: [Counter; 2],
    pub closed: u64,
    pub duration: Histogram,
    /// Indexed by `HostIdx`; empty unless host metrics are on.
    pub hosts: Vec<[Counter; 2]>,
}

impl TagTotals {
    pub fn new() -> Self {
        TagTotals {
            ctr: Default::default(),
            closed: 0,
            duration: Histogram::new(DURATION_BOUNDS),
            hosts: Vec::new(),
        }
    }
}

impl Default for TagTotals {
    fn default() -> Self {
        Self::new()
    }
}

pub struct Totals {
    pub tags: Vec<TagTotals>,
    host_metrics: bool,
}

impl Totals {
    pub fn new(host_metrics: bool) -> Self {
        Totals {
            tags: Vec::new(),
            host_metrics,
        }
    }

    pub fn tag(&mut self, t: TagIdx) -> &mut TagTotals {
        let t = usize::from(t);
        if self.tags.len() <= t {
            self.tags.resize_with(t + 1, TagTotals::new);
        }
        &mut self.tags[t]
    }

    pub fn add(&mut self, t: TagIdx, h: HostIdx, d: &[Counter; 2]) {
        let host_metrics = self.host_metrics;
        let tt = self.tag(t);
        add(&mut tt.ctr, d);
        if host_metrics {
            let h = usize::from(h);
            if tt.hosts.len() <= h {
                tt.hosts.resize(h + 1, Default::default());
            }
            add(&mut tt.hosts[h], d);
        }
    }

    pub fn host_metrics(&self) -> bool {
        self.host_metrics
    }
}

pub fn add(acc: &mut [Counter; 2], d: &[Counter; 2]) {
    for (a, d) in acc.iter_mut().zip(d) {
        a.bytes += d.bytes;
        a.packets += d.packets;
    }
}

pub const PROTOS: [&str; 4] = ["tcp", "udp", "icmp", "other"];
const TCP_STATES: usize = 11;
const OTHER_STATES: [&str; 3] = ["unreplied", "replied", "assured"];

/// The last complete dump's view of the conntrack table.
#[derive(Clone, Default)]
pub struct Snapshot {
    /// Indexed by `TagIdx`.
    pub active: Vec<u64>,
    by_state: [[u64; TCP_STATES]; 4],
    pub offloaded: u64,
}

impl Snapshot {
    pub fn count(&mut self, tag: TagIdx, c: &Conn) {
        let t = usize::from(tag);
        if self.active.len() <= t {
            self.active.resize(t + 1, 0);
        }
        self.active[t] += 1;
        let (p, s) = match c.orig.proto {
            IPPROTO_TCP => (
                0,
                c.tcp_state
                    .map_or(TCP_STATES - 1, |s| usize::from(s).min(TCP_STATES - 1)),
            ),
            proto => {
                let p = match proto {
                    IPPROTO_UDP => 1,
                    IPPROTO_ICMP => 2,
                    _ => 3,
                };
                let s = if c.status & IPS_ASSURED != 0 {
                    2
                } else if c.status & IPS_SEEN_REPLY != 0 {
                    1
                } else {
                    0
                };
                (p, s)
            }
        };
        self.by_state[p][s] += 1;
        self.offloaded += u64::from(c.offloaded());
    }

    /// Every `(proto, state, count)`, including zeros, so series don't come and go.
    pub fn by_state(&self) -> impl Iterator<Item = (&'static str, &'static str, u64)> + '_ {
        PROTOS.iter().enumerate().flat_map(move |(p, &proto)| {
            let n = if p == 0 {
                TCP_STATES
            } else {
                OTHER_STATES.len()
            };
            (0..n).map(move |s| {
                let state = if p == 0 {
                    // Index TCP_STATES - 1 is past the kernel's enum: "unknown".
                    crate::ct::tcp_state_name(s as u8)
                } else {
                    OTHER_STATES[s]
                };
                (proto, state, self.by_state[p][s])
            })
        })
    }
}
