//! The `--tags`, `--hosts` and `--nets` files: one record per line,
//! whitespace-separated fields, `#` starts a comment.

use std::collections::HashMap;
use std::fmt;
use std::net::Ipv4Addr;
use std::ops::RangeInclusive;
use std::path::Path;

/// A parse error, with the 1-based line it occurred on.
#[derive(Debug, PartialEq, Eq)]
pub struct Error {
    pub line: usize,
    pub msg: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.msg)
    }
}

impl std::error::Error for Error {}

/// Reads and parses `path`, prefixing errors with it.
pub fn load<T>(path: &Path, parse: fn(&str) -> Result<T, Error>) -> Result<T, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// `0x01 lan_inet`: conntrack mark to tag label. Marks fit a `u8` because the
/// exporter's aggregates are indexed by it.
pub fn parse_tags(text: &str) -> Result<Vec<(u8, String)>, Error> {
    let mut out: Vec<(u8, String)> = Vec::new();
    records(text, 2..=2, |line, f| {
        let mark = parse_mark(f[0]).ok_or_else(|| err(line, format!("bad mark {:?}", f[0])))?;
        let name = label(line, f[1])?;
        if out.iter().any(|(m, _)| *m == mark) {
            return Err(err(line, format!("duplicate mark {mark:#04x}")));
        }
        if out.iter().any(|(_, n)| *n == name) {
            return Err(err(line, format!("duplicate tag {name}")));
        }
        out.push((mark, name));
        Ok(())
    })?;
    Ok(out)
}

/// `10.50.0.35 pitcairn`: reserved address to host label.
pub fn parse_hosts(text: &str) -> Result<Vec<(Ipv4Addr, String)>, Error> {
    let mut seen = HashMap::new();
    let mut out = Vec::new();
    records(text, 2..=2, |line, f| {
        let addr = parse_addr(line, f[0])?;
        if let Some(prev) = seen.insert(addr, line) {
            return Err(err(line, format!("{addr} already on line {prev}")));
        }
        out.push((addr, f[1].to_owned()));
        Ok(())
    })?;
    Ok(out)
}

/// One `--nets` line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Net {
    pub addr: Ipv4Addr,
    pub prefix: u8,
    /// Interface name, also the `net` label.
    pub name: String,
    /// Stable IPFIX interface index, independent of the kernel's.
    pub ifindex: u32,
    /// 802.1Q VLAN ID for IPFIX, 0 when untagged.
    pub vlan: u16,
}

impl Net {
    pub fn contains(&self, a: Ipv4Addr) -> bool {
        u32::from(a) & mask(self.prefix) == u32::from(self.addr)
    }
}

const fn mask(prefix: u8) -> u32 {
    match prefix {
        0 => 0,
        p => u32::MAX << (32 - p),
    }
}

/// The name of the line that is the WAN rather than an internal network.
pub const WAN: &str = "wan";

/// The configured networks, most specific first. The `wan` line maps the
/// WAN interface for IPFIX and is never internal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Nets {
    nets: Vec<Net>,
}

impl Nets {
    /// The internal (non-WAN) net containing `a`.
    pub fn internal(&self, a: Ipv4Addr) -> Option<&Net> {
        self.nets.iter().find(|n| n.name != WAN && n.contains(a))
    }

    pub fn wan(&self) -> Option<&Net> {
        self.nets.iter().find(|n| n.name == WAN)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Net> {
        self.nets.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }
}

/// `10.50.0.0/24 lan 2 [vlan]`: CIDR, interface name, IPFIX ifindex and an
/// optional 802.1Q VLAN ID. An interface may carry several CIDRs, all with
/// the same ifindex and VLAN.
pub fn parse_nets(text: &str) -> Result<Nets, Error> {
    let mut nets: Vec<Net> = Vec::new();
    records(text, 3..=4, |line, f| {
        let (a, p) = f[0]
            .split_once('/')
            .ok_or_else(|| err(line, format!("{:?} is not a CIDR", f[0])))?;
        let addr = parse_addr(line, a)?;
        let prefix = p
            .parse::<u8>()
            .ok()
            .filter(|&p| p <= 32)
            .ok_or_else(|| err(line, format!("bad prefix length {p:?}")))?;
        if u32::from(addr) & !mask(prefix) != 0 {
            return Err(err(line, format!("{} has host bits set", f[0])));
        }
        let name = label(line, f[1])?;
        let ifindex = f[2]
            .parse::<u32>()
            .map_err(|_| err(line, format!("bad ifindex {:?}", f[2])))?;
        let vlan = match f.get(3) {
            None => 0,
            Some(v) => v
                .parse::<u16>()
                .ok()
                .filter(|&v| v < 4095)
                .ok_or_else(|| err(line, format!("bad VLAN ID {v:?}")))?,
        };
        if let Some(n) = nets.iter().find(|n| n.name == name && n.ifindex != ifindex) {
            return Err(err(
                line,
                format!("{name} already has ifindex {}", n.ifindex),
            ));
        }
        if let Some(n) = nets.iter().find(|n| n.name == name && n.vlan != vlan) {
            return Err(err(line, format!("{name} already has VLAN {}", n.vlan)));
        }
        if nets.iter().any(|n| n.addr == addr && n.prefix == prefix) {
            return Err(err(line, format!("duplicate net {}", f[0])));
        }
        nets.push(Net {
            addr,
            prefix,
            name,
            ifindex,
            vlan,
        });
        Ok(())
    })?;
    // Stable, so equal prefixes keep file order.
    nets.sort_by_key(|n| std::cmp::Reverse(n.prefix));
    Ok(Nets { nets })
}

fn records(
    text: &str,
    fields: RangeInclusive<usize>,
    mut f: impl FnMut(usize, &[&str]) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut buf = Vec::with_capacity(*fields.end());
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        let body = raw.split_once('#').map_or(raw, |(b, _)| b);
        buf.clear();
        buf.extend(body.split_whitespace());
        match buf.len() {
            0 => continue,
            n if fields.contains(&n) => f(line, &buf)?,
            n => {
                let want = match (fields.start(), fields.end()) {
                    (a, b) if a == b => a.to_string(),
                    (a, b) => format!("{a} to {b}"),
                };
                return Err(err(line, format!("expected {want} fields, found {n}")));
            }
        }
    }
    Ok(())
}

fn err(line: usize, msg: String) -> Error {
    Error { line, msg }
}

fn parse_mark(s: &str) -> Option<u8> {
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => u8::from_str_radix(hex, 16).ok(),
        None => s.parse().ok(),
    }
}

fn parse_addr(line: usize, s: &str) -> Result<Ipv4Addr, Error> {
    s.parse()
        .map_err(|_| err(line, format!("bad IPv4 address {s:?}")))
}

/// Tag and net names become label values and dashboard keys, so keep them plain.
fn label(line: usize, s: &str) -> Result<String, Error> {
    if s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        Ok(s.to_owned())
    } else {
        Err(err(line, format!("{s:?} must be [A-Za-z0-9_]")))
    }
}
