//! ctnetlink conntrack entries: dump replies and destroy events.

use crate::nl::Error;
use crate::nl::attr::{self, Attrs};
use crate::nl::consts::*;
use crate::nl::msg::Message;
use std::net::Ipv4Addr;

/// One direction of a connection. For ICMP, `sport` is the echo id and
/// `dport` is `type << 8 | code`, as in IPFIX `icmpTypeCodeIPv4`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Tuple {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counter {
    pub packets: u64,
    pub bytes: u64,
}

/// A conntrack entry. Attributes the kernel omits read as zero: counters
/// without `nf_conntrack_acct`, timestamps without `nf_conntrack_timestamp`,
/// `stop_ns` outside destroy events, and the mark when it's zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Conn {
    pub id: u32,
    pub orig: Tuple,
    pub reply: Tuple,
    pub mark: u32,
    pub status: u32,
    /// Indexed by `ORIG` and `REPLY`.
    pub counters: [Counter; 2],
    pub start_ns: u64,
    pub stop_ns: u64,
    pub tcp_state: Option<u8>,
}

pub const ORIG: usize = 0;
pub const REPLY: usize = 1;

impl Conn {
    /// In a flowtable, software or hardware.
    pub fn offloaded(&self) -> bool {
        self.status & IPS_OFFLOAD != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `IPCTNL_MSG_CT_NEW`: a dump reply (or a new/update event).
    New,
    /// `IPCTNL_MSG_CT_DELETE`: a destroy event.
    Destroy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    V4(Conn),
    /// Not decoded: bermuda blocks IPv6, so these are only counted.
    Ipv6,
    /// Another `nfgen_family`, not decoded.
    Other(u8),
}

/// Decodes a ctnetlink entry message. Unknown attributes are skipped.
pub fn decode(m: &Message<'_>) -> Result<(Kind, Entry), Error> {
    let kind = match (m.subsys(), m.subtype()) {
        (NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_NEW) => Kind::New,
        (NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_DELETE) => Kind::Destroy,
        _ => return Err(Error::Malformed("not a ctnetlink entry message")),
    };
    let (g, attrs) = m.nfgen()?;
    let entry = match g.family {
        AF_INET => Entry::V4(conn(attrs)?),
        AF_INET6 => Entry::Ipv6,
        f => Entry::Other(f),
    };
    Ok((kind, entry))
}

fn conn(attrs: Attrs<'_>) -> Result<Conn, Error> {
    let (mut id, mut orig, mut reply) = (None, None, None);
    let mut c = Conn {
        id: 0,
        orig: UNSET,
        reply: UNSET,
        mark: 0,
        status: 0,
        counters: [Counter::default(); 2],
        start_ns: 0,
        stop_ns: 0,
        tcp_state: None,
    };
    for a in attrs {
        let (ty, b) = a?;
        match ty {
            CTA_ID => id = Some(attr::be32(b)?),
            CTA_TUPLE_ORIG => orig = Some(tuple(b)?),
            CTA_TUPLE_REPLY => reply = Some(tuple(b)?),
            CTA_MARK => c.mark = attr::be32(b)?,
            CTA_STATUS => c.status = attr::be32(b)?,
            CTA_COUNTERS_ORIG => c.counters[ORIG] = counter(b)?,
            CTA_COUNTERS_REPLY => c.counters[REPLY] = counter(b)?,
            CTA_TIMESTAMP => {
                for a in Attrs::new(b) {
                    let (ty, b) = a?;
                    match ty {
                        CTA_TIMESTAMP_START => c.start_ns = attr::be64(b)?,
                        CTA_TIMESTAMP_STOP => c.stop_ns = attr::be64(b)?,
                        _ => {}
                    }
                }
            }
            CTA_PROTOINFO => {
                for a in Attrs::new(b) {
                    if let (CTA_PROTOINFO_TCP, b) = a? {
                        for a in Attrs::new(b) {
                            if let (CTA_PROTOINFO_TCP_STATE, b) = a? {
                                c.tcp_state = Some(attr::u8(b)?);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    c.id = id.ok_or(Error::Malformed("CTA_ID missing"))?;
    c.orig = orig.ok_or(Error::Malformed("CTA_TUPLE_ORIG missing"))?;
    c.reply = reply.ok_or(Error::Malformed("CTA_TUPLE_REPLY missing"))?;
    Ok(c)
}

const UNSET: Tuple = Tuple {
    src: Ipv4Addr::UNSPECIFIED,
    dst: Ipv4Addr::UNSPECIFIED,
    proto: 0,
    sport: 0,
    dport: 0,
};

fn tuple(b: &[u8]) -> Result<Tuple, Error> {
    let (mut src, mut dst, mut proto) = (None, None, None);
    let mut t = UNSET;
    let (mut icmp_type, mut icmp_code) = (0u8, 0u8);
    for a in Attrs::new(b) {
        match a? {
            (CTA_TUPLE_IP, b) => {
                for a in Attrs::new(b) {
                    match a? {
                        (CTA_IP_V4_SRC, b) => src = Some(attr::ipv4(b)?),
                        (CTA_IP_V4_DST, b) => dst = Some(attr::ipv4(b)?),
                        _ => {}
                    }
                }
            }
            (CTA_TUPLE_PROTO, b) => {
                for a in Attrs::new(b) {
                    match a? {
                        (CTA_PROTO_NUM, b) => proto = Some(attr::u8(b)?),
                        (CTA_PROTO_SRC_PORT | CTA_PROTO_ICMP_ID, b) => t.sport = attr::be16(b)?,
                        (CTA_PROTO_DST_PORT, b) => t.dport = attr::be16(b)?,
                        (CTA_PROTO_ICMP_TYPE, b) => icmp_type = attr::u8(b)?,
                        (CTA_PROTO_ICMP_CODE, b) => icmp_code = attr::u8(b)?,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    t.src = src.ok_or(Error::Malformed("CTA_IP_V4_SRC missing"))?;
    t.dst = dst.ok_or(Error::Malformed("CTA_IP_V4_DST missing"))?;
    t.proto = proto.ok_or(Error::Malformed("CTA_PROTO_NUM missing"))?;
    if t.proto == IPPROTO_ICMP {
        t.dport = u16::from_be_bytes([icmp_type, icmp_code]);
    }
    Ok(t)
}

fn counter(b: &[u8]) -> Result<Counter, Error> {
    let mut c = Counter::default();
    for a in Attrs::new(b) {
        match a? {
            (CTA_COUNTERS_PACKETS, b) => c.packets = attr::be64(b)?,
            (CTA_COUNTERS_BYTES, b) => c.bytes = attr::be64(b)?,
            _ => {}
        }
    }
    Ok(c)
}

/// Lower-case `enum tcp_conntrack` name, for labels.
pub fn tcp_state_name(s: u8) -> &'static str {
    match s {
        TCP_CONNTRACK_NONE => "none",
        TCP_CONNTRACK_SYN_SENT => "syn_sent",
        TCP_CONNTRACK_SYN_RECV => "syn_recv",
        TCP_CONNTRACK_ESTABLISHED => "established",
        TCP_CONNTRACK_FIN_WAIT => "fin_wait",
        TCP_CONNTRACK_CLOSE_WAIT => "close_wait",
        TCP_CONNTRACK_LAST_ACK => "last_ack",
        TCP_CONNTRACK_TIME_WAIT => "time_wait",
        TCP_CONNTRACK_CLOSE => "close",
        TCP_CONNTRACK_SYN_SENT2 => "syn_sent2",
        _ => "unknown",
    }
}
