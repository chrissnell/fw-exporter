//! IPFIX (RFC 7011) export of conntrack flows.
//!
//! Records are built from plain tuples so the encoder stays independent of
//! netlink; [`exporter`] maps conntrack entries into [`Flow`] and sends them.

pub mod encode;
pub mod exporter;

use std::net::Ipv4Addr;

pub use encode::{Encoder, Full, PACKET_LEN, RECORD_LEN, TEMPLATE_ID};

pub const PROTO_TCP: u8 = 6;

/// One direction of a conntrack entry, as the kernel reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tuple {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub sport: u16,
    pub dport: u16,
}

/// Interface identity as exported: a stable index from config, not the
/// kernel ifindex, plus the 802.1Q VLAN ID (0 when untagged).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Iface {
    pub index: u32,
    pub vlan: u16,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub octets: u64,
    pub packets: u64,
}

/// flowEndReason (IE 136).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EndReason {
    IdleTimeout = 1,
    ActiveTimeout = 2,
    EndOfFlowDetected = 3,
}

/// flowDirection (IE 61).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Direction {
    Ingress = 0,
    Egress = 1,
}

/// The time covered by a record and why it was emitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    /// Epoch milliseconds. For interim records, the previous record's end
    /// (or the flow's start), so consecutive deltas never overlap.
    pub start_ms: u64,
    pub end_ms: u64,
    pub reason: EndReason,
}

impl Span {
    /// A periodic record for a flow that is still open.
    pub fn interim(start_ms: u64, end_ms: u64) -> Self {
        Self {
            start_ms,
            end_ms,
            reason: EndReason::ActiveTimeout,
        }
    }

    /// The last record of a destroyed flow. Only TCP has an observable end;
    /// everything else is removed when conntrack times it out.
    pub fn closed(start_ms: u64, end_ms: u64, proto: u8) -> Self {
        let reason = if proto == PROTO_TCP {
            EndReason::EndOfFlowDetected
        } else {
            EndReason::IdleTimeout
        };
        Self {
            start_ms,
            end_ms,
            reason,
        }
    }
}

/// One data record, field for field as the template lays it out.
/// samplingInterval is not here: it is always 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
    pub octets: u64,
    pub packets: u64,
    pub start_ms: u64,
    pub end_ms: u64,
    pub ingress: u32,
    pub egress: u32,
    pub vlan: u16,
    pub nat_src: Ipv4Addr,
    pub nat_sport: u16,
    pub nat_dst: Ipv4Addr,
    pub nat_dport: u16,
    pub reason: EndReason,
    pub direction: Direction,
}

/// A conntrack entry reduced to what the records need.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flow {
    pub proto: u8,
    pub orig: Tuple,
    pub reply: Tuple,
    /// Where the client (`orig.src`) is.
    pub client: Iface,
    /// Where the server (`reply.src`) is.
    pub server: Iface,
}

impl Flow {
    /// The client → server and server → client records for one span.
    ///
    /// The main address fields always carry the real endpoints (client
    /// `orig.src`, server `reply.src`); the NAT fields carry the translated
    /// side: the client as the server saw it (`reply.dst`) and the server as
    /// the client addressed it (`orig.dst`). This holds for SNAT, DNAT,
    /// hairpin and no NAT alike, and is deliberately not the strict IPFIX
    /// pre/post-NAT reading.
    ///
    /// Both records are flowDirection ingress: each describes packets as they
    /// enter the router on `ingress` and leave on `egress`.
    pub fn records(&self, orig: Counters, reply: Counters, span: Span) -> [Record; 2] {
        let (o, r) = (&self.orig, &self.reply);
        let rec = |c: Counters, from: Iface, to: Iface| Record {
            src: o.src,
            dst: r.src,
            proto: self.proto,
            sport: o.sport,
            dport: r.sport,
            octets: c.octets,
            packets: c.packets,
            start_ms: span.start_ms,
            end_ms: span.end_ms,
            ingress: from.index,
            egress: to.index,
            vlan: from.vlan,
            nat_src: r.dst,
            nat_sport: r.dport,
            nat_dst: o.dst,
            nat_dport: o.dport,
            reason: span.reason,
            direction: Direction::Ingress,
        };
        let fwd = rec(orig, self.client, self.server);
        let back = Record {
            src: r.src,
            dst: o.src,
            sport: r.sport,
            dport: o.sport,
            nat_src: o.dst,
            nat_sport: o.dport,
            nat_dst: r.dst,
            nat_dport: r.dport,
            ..rec(reply, self.server, self.client)
        };
        [fwd, back]
    }
}
