//! Test-only netlink writer.
#![allow(dead_code)]

use fw_exporter::nl::consts::*;
use std::net::Ipv4Addr;

/// Builds an attribute stream; `nest` sets `NLA_F_NESTED` like the kernel.
#[derive(Default)]
pub struct W(pub Vec<u8>);

impl W {
    pub fn new() -> W {
        W::default()
    }

    pub fn raw(&mut self, ty: u16, data: &[u8]) -> &mut W {
        let len = (NLA_HDRLEN + data.len()) as u16;
        self.0.extend_from_slice(&len.to_ne_bytes());
        self.0.extend_from_slice(&ty.to_ne_bytes());
        self.0.extend_from_slice(data);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }

    pub fn u8(&mut self, ty: u16, v: u8) -> &mut W {
        self.raw(ty, &[v])
    }

    pub fn be16(&mut self, ty: u16, v: u16) -> &mut W {
        self.raw(ty | NLA_F_NET_BYTEORDER, &v.to_be_bytes())
    }

    pub fn be32(&mut self, ty: u16, v: u32) -> &mut W {
        self.raw(ty | NLA_F_NET_BYTEORDER, &v.to_be_bytes())
    }

    pub fn be64(&mut self, ty: u16, v: u64) -> &mut W {
        self.raw(ty | NLA_F_NET_BYTEORDER, &v.to_be_bytes())
    }

    pub fn ipv4(&mut self, ty: u16, a: Ipv4Addr) -> &mut W {
        self.raw(ty, &a.octets())
    }

    pub fn nest(&mut self, ty: u16, f: impl FnOnce(&mut W)) -> &mut W {
        let mut inner = W::new();
        f(&mut inner);
        self.raw(ty | NLA_F_NESTED, &inner.0)
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

pub fn nlmsg(ty: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let len = (NLMSG_HDRLEN + payload.len()) as u32;
    let mut b = Vec::with_capacity(len as usize + 3);
    b.extend_from_slice(&len.to_ne_bytes());
    b.extend_from_slice(&ty.to_ne_bytes());
    b.extend_from_slice(&flags.to_ne_bytes());
    b.extend_from_slice(&seq.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    b.extend_from_slice(payload);
    b.resize(b.len().next_multiple_of(4), 0);
    b
}

/// An nfnetlink message: `nfgenmsg` then `attrs`.
pub fn nfnl(subsys: u16, msg: u16, flags: u16, seq: u32, family: u8, attrs: &[u8]) -> Vec<u8> {
    let mut p = vec![family, NFNETLINK_V0, 0, 0];
    p.extend_from_slice(attrs);
    nlmsg((subsys << 8) | msg, flags, seq, &p)
}

pub fn ct(msg: u16, flags: u16, seq: u32, family: u8, attrs: &W) -> Vec<u8> {
    nfnl(
        NFNL_SUBSYS_CTNETLINK,
        msg,
        flags,
        seq,
        family,
        attrs.bytes(),
    )
}

pub fn error(seq: u32, errno: i32) -> Vec<u8> {
    let mut p = errno.to_ne_bytes().to_vec();
    p.extend_from_slice(&[0; NLMSG_HDRLEN]);
    nlmsg(NLMSG_ERROR, 0, seq, &p)
}

pub fn done(seq: u32) -> Vec<u8> {
    nlmsg(NLMSG_DONE, NLM_F_MULTI, seq, &0i32.to_ne_bytes())
}

pub fn tuple(w: &mut W, ty: u16, src: [u8; 4], dst: [u8; 4], proto: u8, sport: u16, dport: u16) {
    w.nest(ty, |t| {
        t.nest(CTA_TUPLE_IP, |ip| {
            ip.ipv4(CTA_IP_V4_SRC, src.into())
                .ipv4(CTA_IP_V4_DST, dst.into());
        })
        .nest(CTA_TUPLE_PROTO, |p| {
            p.u8(CTA_PROTO_NUM, proto)
                .be16(CTA_PROTO_SRC_PORT, sport)
                .be16(CTA_PROTO_DST_PORT, dport);
        });
    });
}

pub fn counters(w: &mut W, ty: u16, packets: u64, bytes: u64) {
    w.nest(ty, |c| {
        c.be64(CTA_COUNTERS_PACKETS, packets)
            .be64(CTA_COUNTERS_BYTES, bytes);
    });
}

/// A SNATed TCP flow with every attribute `ct::decode` reads.
pub fn full_tcp() -> W {
    let mut w = W::new();
    tuple(
        &mut w,
        CTA_TUPLE_ORIG,
        [10, 50, 0, 35],
        [1, 1, 1, 1],
        IPPROTO_TCP,
        40000,
        443,
    );
    tuple(
        &mut w,
        CTA_TUPLE_REPLY,
        [1, 1, 1, 1],
        [203, 0, 113, 7],
        IPPROTO_TCP,
        443,
        40000,
    );
    w.be32(CTA_STATUS, IPS_ASSURED | IPS_OFFLOAD)
        .be32(CTA_MARK, 0x21)
        .be32(CTA_ID, 0xdead_beef);
    counters(&mut w, CTA_COUNTERS_ORIG, 10, 1_000);
    counters(&mut w, CTA_COUNTERS_REPLY, 20, 30_000);
    w.nest(CTA_TIMESTAMP, |t| {
        t.be64(CTA_TIMESTAMP_START, 1_700_000_000_000_000_000)
            .be64(CTA_TIMESTAMP_STOP, 1_700_000_005_000_000_000);
    });
    w.nest(CTA_PROTOINFO, |p| {
        p.nest(CTA_PROTOINFO_TCP, |t| {
            t.u8(CTA_PROTOINFO_TCP_STATE, TCP_CONNTRACK_TIME_WAIT)
                .u8(2, 7)
                .u8(3, 7);
        });
    });
    w
}
