mod common;

use common::*;
use fw_exporter::ct::{self, Conn, Counter, Entry, Kind, REPLY, Tuple, decode};
use fw_exporter::nl::Error;
use fw_exporter::nl::consts::*;
use fw_exporter::nl::msg::{Msg, Msgs};
use std::net::Ipv4Addr;

fn decode_one(b: &[u8]) -> Result<(Kind, Entry), Error> {
    match Msgs::new(b).next().unwrap()? {
        Msg::Data(m) => decode(&m),
        other => panic!("{other:?}"),
    }
}

fn v4(b: &[u8]) -> Conn {
    match decode_one(b).unwrap().1 {
        Entry::V4(c) => c,
        e => panic!("{e:?}"),
    }
}

fn malformed(r: Result<(Kind, Entry), Error>) {
    assert!(
        matches!(r, Err(Error::Malformed(_))),
        "expected Malformed, got {r:?}"
    );
}

/// Minimal entry; `extra` appends attributes.
fn minimal(extra: impl FnOnce(&mut W)) -> W {
    let mut w = W::new();
    w.be32(CTA_ID, 1);
    tuple(
        &mut w,
        CTA_TUPLE_ORIG,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        IPPROTO_UDP,
        1000,
        53,
    );
    tuple(
        &mut w,
        CTA_TUPLE_REPLY,
        [10, 0, 0, 2],
        [10, 0, 0, 1],
        IPPROTO_UDP,
        53,
        1000,
    );
    extra(&mut w);
    w
}

#[test]
fn every_attribute() {
    let b = ct(IPCTNL_MSG_CT_DELETE, 0, 0, AF_INET, &full_tcp());
    let (kind, entry) = decode_one(&b).unwrap();
    assert_eq!(kind, Kind::Destroy);
    let tcp = |src: [u8; 4], dst: [u8; 4], sport, dport| Tuple {
        src: src.into(),
        dst: dst.into(),
        proto: IPPROTO_TCP,
        sport,
        dport,
    };
    assert_eq!(
        entry,
        Entry::V4(Conn {
            id: 0xdead_beef,
            orig: tcp([10, 50, 0, 35], [1, 1, 1, 1], 40000, 443),
            reply: tcp([1, 1, 1, 1], [203, 0, 113, 7], 443, 40000),
            mark: 0x21,
            status: IPS_ASSURED | IPS_OFFLOAD,
            counters: [
                Counter {
                    packets: 10,
                    bytes: 1_000
                },
                Counter {
                    packets: 20,
                    bytes: 30_000
                },
            ],
            start_ns: 1_700_000_000_000_000_000,
            stop_ns: 1_700_000_005_000_000_000,
            tcp_state: Some(TCP_CONNTRACK_TIME_WAIT),
        })
    );
    let Entry::V4(c) = entry else { unreachable!() };
    assert!(c.offloaded());
}

#[test]
fn dump_reply_is_new() {
    let b = ct(IPCTNL_MSG_CT_NEW, NLM_F_MULTI, 3, AF_INET, &full_tcp());
    assert_eq!(decode_one(&b).unwrap().0, Kind::New);
}

#[test]
fn optional_attributes_default() {
    let c = v4(&ct(IPCTNL_MSG_CT_NEW, 0, 0, AF_INET, &minimal(|_| {})));
    assert_eq!(c.id, 1);
    assert_eq!((c.mark, c.status, c.start_ns, c.stop_ns), (0, 0, 0, 0));
    assert_eq!(c.counters, [Counter::default(); 2]);
    assert_eq!(c.tcp_state, None);
    assert!(!c.offloaded());
    assert_eq!(c.orig.dst, Ipv4Addr::new(10, 0, 0, 2));
    assert_eq!(
        (c.orig.proto, c.orig.sport, c.orig.dport),
        (IPPROTO_UDP, 1000, 53)
    );
}

#[test]
fn icmp_tuple() {
    let mut w = W::new();
    w.be32(CTA_ID, 9);
    for ty in [CTA_TUPLE_ORIG, CTA_TUPLE_REPLY] {
        w.nest(ty, |t| {
            t.nest(CTA_TUPLE_IP, |ip| {
                ip.ipv4(CTA_IP_V4_SRC, [10, 0, 0, 1].into())
                    .ipv4(CTA_IP_V4_DST, [8, 8, 8, 8].into());
            })
            .nest(CTA_TUPLE_PROTO, |p| {
                p.u8(CTA_PROTO_NUM, IPPROTO_ICMP)
                    .be16(CTA_PROTO_ICMP_ID, 0x4242)
                    .u8(CTA_PROTO_ICMP_TYPE, 8)
                    .u8(CTA_PROTO_ICMP_CODE, 0);
            });
        });
    }
    let c = v4(&ct(IPCTNL_MSG_CT_NEW, 0, 0, AF_INET, &w));
    assert_eq!(
        (c.orig.proto, c.orig.sport, c.orig.dport),
        (IPPROTO_ICMP, 0x4242, 0x0800)
    );
}

#[test]
fn unknown_attributes_skipped() {
    let w = minimal(|w| {
        w.raw(200, &[1, 2, 3]); // future top-level attribute
        w.be32(7, 120); // CTA_TIMEOUT
        w.nest(CTA_PROTOINFO, |p| {
            p.nest(2, |d| {
                d.u8(1, 4); // CTA_PROTOINFO_DCCP
            });
        });
        w.nest(CTA_COUNTERS_REPLY, |c| {
            c.raw(5, &[0; 4]) // CTA_COUNTERS_PAD
                .be64(CTA_COUNTERS_BYTES, 99);
        });
    });
    let mut w = w;
    // Zone inside a tuple.
    w.nest(CTA_TUPLE_ORIG, |t| {
        t.be16(3, 7)
            .nest(CTA_TUPLE_IP, |ip| {
                ip.ipv4(CTA_IP_V4_SRC, [1, 2, 3, 4].into())
                    .ipv4(CTA_IP_V4_DST, [5, 6, 7, 8].into());
            })
            .nest(CTA_TUPLE_PROTO, |p| {
                p.u8(CTA_PROTO_NUM, IPPROTO_UDP).raw(99, &[]);
            });
    });
    let c = v4(&ct(IPCTNL_MSG_CT_NEW, 0, 0, AF_INET, &w));
    assert_eq!(c.tcp_state, None);
    assert_eq!(
        c.counters[REPLY],
        Counter {
            packets: 0,
            bytes: 99
        }
    );
    // The later CTA_TUPLE_ORIG wins.
    assert_eq!(c.orig.src, Ipv4Addr::new(1, 2, 3, 4));
    assert_eq!((c.orig.sport, c.orig.dport), (0, 0));
}

#[test]
fn ipv6_and_other_families_skipped() {
    // Contents aren't parsed: an empty body still reports the family.
    let b = ct(IPCTNL_MSG_CT_DELETE, 0, 0, AF_INET6, &W::new());
    assert_eq!(decode_one(&b).unwrap(), (Kind::Destroy, Entry::Ipv6));
    let b = ct(IPCTNL_MSG_CT_NEW, 0, 0, 7, &W::new());
    assert_eq!(decode_one(&b).unwrap(), (Kind::New, Entry::Other(7)));
}

#[test]
fn required_attributes() {
    let mut w = W::new();
    tuple(&mut w, CTA_TUPLE_ORIG, [1, 1, 1, 1], [2, 2, 2, 2], 6, 1, 2);
    tuple(&mut w, CTA_TUPLE_REPLY, [2, 2, 2, 2], [1, 1, 1, 1], 6, 2, 1);
    malformed(decode_one(&ct(IPCTNL_MSG_CT_NEW, 0, 0, AF_INET, &w)));

    let mut w = W::new();
    w.be32(CTA_ID, 1);
    tuple(&mut w, CTA_TUPLE_ORIG, [1, 1, 1, 1], [2, 2, 2, 2], 6, 1, 2);
    malformed(decode_one(&ct(IPCTNL_MSG_CT_NEW, 0, 0, AF_INET, &w)));

    // Tuple without addresses.
    let w = minimal(|w| {
        w.nest(CTA_TUPLE_REPLY, |t| {
            t.nest(CTA_TUPLE_PROTO, |p| {
                p.u8(CTA_PROTO_NUM, 6);
            });
        });
    });
    malformed(decode_one(&ct(IPCTNL_MSG_CT_NEW, 0, 0, AF_INET, &w)));
}

#[test]
fn wrong_sizes_rejected() {
    let w = minimal(|w| {
        w.raw(CTA_MARK, &[0, 0, 1]);
    });
    malformed(decode_one(&ct(IPCTNL_MSG_CT_NEW, 0, 0, AF_INET, &w)));
    let w = minimal(|w| {
        w.nest(CTA_TIMESTAMP, |t| {
            t.be32(CTA_TIMESTAMP_START, 1);
        });
    });
    malformed(decode_one(&ct(IPCTNL_MSG_CT_NEW, 0, 0, AF_INET, &w)));
}

#[test]
fn truncated_nested_rejected() {
    let full = full_tcp();
    // Cut the last nested attribute (CTA_PROTOINFO) short, then fix up its
    // outer length so only the inner stream is broken.
    let mut w = W::new();
    w.0.extend_from_slice(&full.0);
    let mut nested = W::new();
    nested.nest(CTA_PROTOINFO_TCP, |t| {
        t.u8(CTA_PROTOINFO_TCP_STATE, 3);
    });
    let inner = &nested.0[..nested.0.len() - 6];
    w.raw(CTA_PROTOINFO | NLA_F_NESTED, inner);
    malformed(decode_one(&ct(IPCTNL_MSG_CT_NEW, 0, 0, AF_INET, &w)));
}

#[test]
fn wrong_message_type() {
    let b = ct(IPCTNL_MSG_CT_GET, 0, 0, AF_INET, &full_tcp());
    malformed(decode_one(&b));
    let b = nfnl(2, IPCTNL_MSG_CT_NEW, 0, 0, AF_INET, full_tcp().bytes());
    malformed(decode_one(&b));
}

#[test]
fn tcp_state_names() {
    assert_eq!(ct::tcp_state_name(TCP_CONNTRACK_ESTABLISHED), "established");
    assert_eq!(ct::tcp_state_name(TCP_CONNTRACK_SYN_SENT2), "syn_sent2");
    assert_eq!(ct::tcp_state_name(200), "unknown");
}
