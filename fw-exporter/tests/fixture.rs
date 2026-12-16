//! Decodes datagrams recorded with `fw-exporter --record` on a 6.18 kernel
//! with `nf_conntrack_acct=1` and `nf_conntrack_timestamp=1`.

use fw_exporter::ct::{Conn, Entry, Kind, ORIG, REPLY, decode};
use fw_exporter::nl::consts::*;
use fw_exporter::nl::msg::{Msg, Msgs};
use std::collections::HashSet;

fn fixture(name: &str) -> Vec<u8> {
    let p = format!(
        "{}/tests/fixtures/ctnetlink/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

/// Decodes every message: the IPv4 entries, the skipped IPv6 count and the
/// `NLMSG_DONE` count.
fn entries(buf: &[u8], want: Kind, multi: bool) -> (Vec<Conn>, usize, usize) {
    let (mut conns, mut v6, mut done) = (Vec::new(), 0, 0);
    for m in Msgs::new(buf) {
        match m.expect("well-formed netlink") {
            Msg::Data(m) => {
                assert_eq!(done, 0, "message after NLMSG_DONE");
                assert_eq!(m.flags & NLM_F_MULTI != 0, multi, "NLM_F_MULTI");
                let (kind, entry) = decode(&m).expect("decodes");
                assert_eq!(kind, want);
                match entry {
                    Entry::V4(c) => conns.push(c),
                    Entry::Ipv6 => v6 += 1,
                    Entry::Other(f) => panic!("family {f}"),
                }
            }
            Msg::Done { .. } => done += 1,
            Msg::Ack { .. } => panic!("unexpected ack"),
        }
    }
    (conns, v6, done)
}

fn plausible(c: &Conn) {
    for t in [&c.orig, &c.reply] {
        assert!(!t.src.is_unspecified() && !t.dst.is_unspecified(), "{c:?}");
        assert!(t.proto != 0, "{c:?}");
    }
    assert_eq!(c.orig.proto, c.reply.proto);
    // Dumps and, on 6.18, destroy events both carry CTA_PROTOINFO.
    assert_eq!(c.tcp_state.is_some(), c.orig.proto == IPPROTO_TCP, "{c:?}");
}

#[test]
fn recorded_dump() {
    let (conns, v6, done) = entries(&fixture("dump.bin"), Kind::New, true);
    assert_eq!((v6, done), (0, 1), "the dump requests AF_INET only");
    assert!(conns.len() >= 5, "only {} entries", conns.len());
    let ids: HashSet<u32> = conns.iter().map(|c| c.id).collect();
    assert_eq!(ids.len(), conns.len(), "duplicate CTA_ID");
    conns.iter().for_each(plausible);
    assert!(conns.iter().all(|c| c.stop_ns == 0));
    assert!(conns.iter().any(|c| c.orig.proto == IPPROTO_TCP));
    assert!(
        conns
            .iter()
            .any(|c| c.start_ns > 0 && c.counters[ORIG].bytes > 0 && c.counters[REPLY].packets > 0),
        "no entry with timestamps and counters"
    );
}

#[test]
fn recorded_destroy_events() {
    let (conns, v6, done) = entries(&fixture("events.bin"), Kind::Destroy, false);
    assert_eq!(done, 0);
    assert!(v6 > 0, "fixture has IPv6 destroys to skip");
    assert!(conns.len() >= 3, "only {} events", conns.len());
    conns.iter().for_each(plausible);
    let timed: Vec<_> = conns.iter().filter(|c| c.start_ns > 0).collect();
    assert!(!timed.is_empty());
    for c in &timed {
        assert!(c.stop_ns >= c.start_ns, "{c:?}");
        // After 2023.
        assert!(c.start_ns > 1_700_000_000_000_000_000, "{c:?}");
    }
    assert!(conns.iter().any(|c| c.orig.proto == IPPROTO_TCP
        && c.counters[ORIG].bytes > 0
        && c.counters[REPLY].bytes > 0));
    assert!(conns.iter().any(|c| c.orig.proto == IPPROTO_ICMP));
}
