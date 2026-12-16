mod common;

use common::*;
use fw_exporter::nl::Error;
use fw_exporter::nl::attr::{self, Attrs};
use fw_exporter::nl::consts::*;
use fw_exporter::nl::msg::{Message, Msg, Msgs, Nfgen, nfnl_request};
use std::net::Ipv4Addr;

fn attrs(b: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, String> {
    Attrs::new(b)
        .map(|a| a.map(|(t, p)| (t, p.to_vec())).map_err(|e| e.to_string()))
        .collect()
}

fn malformed<T: std::fmt::Debug>(r: Result<T, Error>) {
    assert!(
        matches!(r, Err(Error::Malformed(_))),
        "expected Malformed, got {r:?}"
    );
}

#[test]
fn attrs_iterate_and_mask_flags() {
    let mut w = W::new();
    w.u8(1, 7).be16(2, 0x1234).nest(3, |n| {
        n.be32(1, 5);
    });
    let got = attrs(w.bytes()).unwrap();
    assert_eq!(got.len(), 3);
    assert_eq!(got[0], (1, vec![7]));
    assert_eq!(got[1], (2, vec![0x12, 0x34]));
    assert_eq!(got[2].0, 3);
    assert_eq!(attrs(&got[2].1).unwrap(), vec![(1, vec![0, 0, 0, 5])]);
}

#[test]
fn attrs_empty() {
    assert_eq!(Attrs::new(&[]).count(), 0);
}

#[test]
fn last_attr_padding_optional() {
    let mut w = W::new();
    w.u8(9, 1);
    let unpadded = &w.bytes()[..5];
    assert_eq!(attrs(unpadded).unwrap(), vec![(9, vec![1])]);
}

#[test]
fn attrs_reject_truncation() {
    let mut w = W::new();
    w.be32(1, 1);
    let b = w.bytes();
    // Header cut short.
    malformed(Attrs::new(&b[..3]).next().unwrap());
    // Length runs past the buffer.
    malformed(Attrs::new(&b[..6]).next().unwrap());
    // Length below the header size.
    malformed(Attrs::new(&[2, 0, 1, 0]).next().unwrap());
}

#[test]
fn attrs_reject_misaligned_tail_and_stop() {
    let mut w = W::new();
    w.be32(1, 1);
    let mut b = w.0.clone();
    b.extend_from_slice(&[0, 0]);
    let mut it = Attrs::new(&b);
    assert_eq!(it.next().unwrap().unwrap(), (1, &[0, 0, 0, 1][..]));
    malformed(it.next().unwrap());
    assert!(it.next().is_none());
}

#[test]
fn attrs_stop_after_error_inside_stream() {
    let mut w = W::new();
    w.raw(1, &[]);
    w.0.extend_from_slice(&[200, 0, 2, 0]); // claims 200 bytes
    w.raw(3, &[]);
    let r: Vec<_> = Attrs::new(w.bytes()).collect();
    assert_eq!(r.len(), 2);
    assert!(r[0].is_ok());
    assert!(matches!(r[1], Err(Error::Malformed(_))));
}

#[test]
fn typed_getters() {
    assert_eq!(attr::u8(&[9]).unwrap(), 9);
    assert_eq!(attr::be16(&[1, 2]).unwrap(), 0x0102);
    assert_eq!(attr::be32(&[1, 2, 3, 4]).unwrap(), 0x0102_0304);
    assert_eq!(attr::be64(&[0, 0, 0, 0, 0, 0, 1, 0]).unwrap(), 256);
    assert_eq!(
        attr::ipv4(&[10, 50, 0, 1]).unwrap(),
        Ipv4Addr::new(10, 50, 0, 1)
    );
    malformed(attr::u8(&[]));
    malformed(attr::be16(&[1]));
    malformed(attr::be32(&[1, 2, 3]));
    malformed(attr::be64(&[1, 2, 3, 4]));
    malformed(attr::ipv4(&[0; 16]));
}

fn data(m: Result<Msg<'_>, Error>) -> Message<'_> {
    match m {
        Ok(Msg::Data(m)) => m,
        other => panic!("expected data, got {other:?}"),
    }
}

#[test]
fn multipart_dump_across_datagrams() {
    let entry = |id| {
        let mut w = W::new();
        w.be32(CTA_ID, id);
        ct(IPCTNL_MSG_CT_NEW, NLM_F_MULTI, 7, AF_INET, &w)
    };
    let dgram1 = [entry(1), entry(2)].concat();
    let dgram2 = [entry(3), done(7)].concat();

    let mut ids = Vec::new();
    let mut finished = false;
    for dgram in [&dgram1, &dgram2] {
        for m in Msgs::new(dgram) {
            match m.unwrap() {
                Msg::Data(m) => {
                    assert_eq!(m.flags & NLM_F_MULTI, NLM_F_MULTI);
                    assert_eq!(
                        (m.seq, m.subsys(), m.subtype()),
                        (7, NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_NEW)
                    );
                    let (g, mut a) = m.nfgen().unwrap();
                    assert_eq!(
                        g,
                        Nfgen {
                            family: AF_INET,
                            version: 0,
                            res_id: 0
                        }
                    );
                    ids.push(attr::be32(a.next().unwrap().unwrap().1).unwrap());
                }
                Msg::Done { seq } => {
                    assert_eq!(seq, 7);
                    finished = true;
                }
                other => panic!("{other:?}"),
            }
        }
    }
    assert_eq!(ids, [1, 2, 3]);
    assert!(finished);
}

#[test]
fn error_and_ack() {
    let b = [
        error(4, -1),
        error(5, 0),
        nlmsg(0x0101, 0, 6, &[2, 0, 0, 0]),
    ]
    .concat();
    let mut it = Msgs::new(&b);
    match it.next().unwrap() {
        Err(Error::Kernel(e)) => assert_eq!(e.raw_os_error(), Some(1)),
        other => panic!("{other:?}"),
    }
    assert_eq!(it.next().unwrap().unwrap(), Msg::Ack { seq: 5 });
    assert_eq!(data(it.next().unwrap()).seq, 6);
    assert!(it.next().is_none());
}

#[test]
fn done_carrying_error() {
    let b = nlmsg(NLMSG_DONE, NLM_F_MULTI, 1, &(-16i32).to_ne_bytes());
    match Msgs::new(&b).next().unwrap() {
        Err(Error::Kernel(e)) => assert_eq!(e.raw_os_error(), Some(16)),
        other => panic!("{other:?}"),
    }
    // A bare NLMSG_DONE with no payload is a plain end of dump.
    let b = nlmsg(NLMSG_DONE, 0, 2, &[]);
    assert_eq!(Msgs::new(&b).next().unwrap().unwrap(), Msg::Done { seq: 2 });
}

#[test]
fn noop_skipped_overrun_lost() {
    let b = [
        nlmsg(NLMSG_NOOP, 0, 0, &[]),
        nlmsg(NLMSG_OVERRUN, 0, 0, &[]),
        done(1),
    ]
    .concat();
    let r: Vec<_> = Msgs::new(&b).collect();
    assert_eq!(r.len(), 2);
    assert!(matches!(r[0], Err(Error::Lost)));
    assert!(matches!(r[1], Ok(Msg::Done { seq: 1 })));
}

#[test]
fn msgs_reject_malformed() {
    let m = done(1);
    malformed(Msgs::new(&m[..10]).next().unwrap());
    malformed(Msgs::new(&m[..m.len() - 1]).next().unwrap());
    let mut short = m.clone();
    short[0..4].copy_from_slice(&8u32.to_ne_bytes());
    malformed(Msgs::new(&short).next().unwrap());
    let error_no_errno = nlmsg(NLMSG_ERROR, 0, 1, &[0, 0]);
    malformed(Msgs::new(&error_no_errno).next().unwrap());
}

#[test]
fn msgs_reject_misaligned_tail_and_stop() {
    let mut b = [done(1), done(2)].concat();
    b.extend_from_slice(&[0; 3]);
    let r: Vec<_> = Msgs::new(&b).collect();
    assert_eq!(r.len(), 3);
    assert!(matches!(r[2], Err(Error::Malformed(_))));
}

#[test]
fn nfgen_truncated() {
    let b = nlmsg(0x0100, 0, 0, &[2, 0]);
    malformed(data(Msgs::new(&b).next().unwrap()).nfgen());
}

#[test]
fn ct_dump_request_bytes() {
    let req = nfnl_request(
        NFNL_SUBSYS_CTNETLINK,
        IPCTNL_MSG_CT_GET,
        NLM_F_DUMP,
        42,
        AF_INET,
    );
    let m = data(Msgs::new(&req).next().unwrap());
    assert_eq!(m.ty, 0x0101);
    assert_eq!(m.flags, NLM_F_REQUEST | NLM_F_DUMP);
    assert_eq!((m.seq, m.pid), (42, 0));
    assert_eq!(m.payload, [AF_INET, NFNETLINK_V0, 0, 0]);
}
