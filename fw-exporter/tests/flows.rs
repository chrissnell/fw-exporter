//! The accounting state machine, fed synthetic and recorded conntrack entries.

use fw_exporter::config::parse_nets;
use fw_exporter::ct::{self, Conn, Counter, Entry, Kind, ORIG, REPLY, Tuple};
use fw_exporter::flows::state::{Config, State};
use fw_exporter::flows::{End, Record, Sink};
use fw_exporter::metrics::Metric;
use fw_exporter::nl::consts::*;
use fw_exporter::nl::msg::{Msg, Msgs};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const NETS: &str = "0.0.0.0/0 wan 1\n10.50.0.0/24 lan 2\n10.70.0.0/24 iot 4\n";
const T0: u64 = 1_800_000_000_000; // ms
const TICK: u64 = 15_000;

fn state(host_metrics: bool) -> State {
    State::new(Config {
        tags: vec![(1, "lan_inet".into()), (0x20, "portfwd".into())],
        hosts: vec![(ip("10.50.0.35"), "pitcairn".into())],
        nets: parse_nets(NETS).unwrap(),
        host_metrics,
        interval: Duration::from_secs(15),
    })
}

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn tuple(src: &str, sport: u16, dst: &str, dport: u16) -> Tuple {
    Tuple {
        src: ip(src),
        dst: ip(dst),
        proto: IPPROTO_TCP,
        sport,
        dport,
    }
}

/// A SNAT flow from a lan host to the internet, tagged lan_inet.
fn snat(id: u32) -> Conn {
    Conn {
        id,
        orig: tuple("10.50.0.20", 40000, "1.1.1.1", 443),
        reply: tuple("1.1.1.1", 443, "203.0.113.7", 40000),
        mark: 1,
        status: IPS_SEEN_REPLY | IPS_ASSURED,
        counters: [Counter::default(); 2],
        start_ns: (T0 - 5_000) * 1_000_000,
        stop_ns: 0,
        tcp_state: Some(TCP_CONNTRACK_ESTABLISHED),
    }
}

fn grown(mut c: Conn, orig: u64, reply: u64) -> Conn {
    c.counters = [
        Counter {
            packets: orig / 100,
            bytes: orig,
        },
        Counter {
            packets: reply / 100,
            bytes: reply,
        },
    ];
    c
}

fn ended(mut c: Conn, stop_ms: u64) -> Conn {
    c.stop_ns = stop_ms * 1_000_000;
    c.tcp_state = Some(TCP_CONNTRACK_TIME_WAIT);
    c
}

/// One complete tick: dump `entries`, then the destroys that raced it.
fn tick(s: &mut State, now: u64, entries: &[Conn], raced: &[Conn]) {
    s.begin_dump();
    for c in entries {
        s.dumped(c, now);
    }
    for c in raced {
        s.destroyed(c, now);
    }
    s.finish_dump(now);
}

fn value(m: &[Metric], name: &str, labels: &[(&str, &str)]) -> f64 {
    let m = m
        .iter()
        .find(|m| m.name == name)
        .unwrap_or_else(|| panic!("no {name}"));
    let hits: Vec<f64> = m
        .samples
        .iter()
        .filter(|(l, _)| {
            l.len() == labels.len()
                && l.iter()
                    .zip(labels)
                    .all(|((k, v), (k2, v2))| k == k2 && v == v2)
        })
        .map(|(_, v)| *v)
        .collect();
    assert_eq!(hits.len(), 1, "{name}{labels:?} in {:?}", m.samples);
    hits[0]
}

fn bytes(s: &State, tag: &str) -> (f64, f64) {
    let m = s.metrics();
    (
        value(
            &m,
            "fw_flow_bytes_total",
            &[("tag", tag), ("direction", "orig")],
        ),
        value(
            &m,
            "fw_flow_bytes_total",
            &[("tag", tag), ("direction", "reply")],
        ),
    )
}

fn scalar(s: &State, name: &str) -> f64 {
    value(&s.metrics(), name, &[])
}

fn closed(s: &State, tag: &str) -> f64 {
    value(&s.metrics(), "fw_flows_closed_total", &[("tag", tag)])
}

fn durations(s: &State, tag: &str) -> u64 {
    let m = s.metrics();
    let h = m
        .iter()
        .find(|m| m.name == "fw_flow_duration_seconds")
        .unwrap();
    h.histograms
        .iter()
        .find(|(l, _)| l[0].1 == tag)
        .unwrap()
        .1
        .count
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rec {
    id: u32,
    end: End,
    delta: [u64; 2],
    start_ms: u64,
    end_ms: u64,
}

#[derive(Clone, Default)]
struct Recorder {
    recs: Arc<Mutex<Vec<Rec>>>,
    flushes: Arc<Mutex<Vec<u64>>>,
}

impl Sink for Recorder {
    fn record(&mut self, r: &Record<'_>) {
        self.recs.lock().unwrap().push(Rec {
            id: r.conn.id,
            end: r.end,
            delta: [r.delta[ORIG].bytes, r.delta[REPLY].bytes],
            start_ms: r.start_ms,
            end_ms: r.end_ms,
        });
    }
    fn flush(&mut self, now_ms: u64) {
        self.flushes.lock().unwrap().push(now_ms);
    }
    fn metrics(&self, out: &mut Vec<Metric>) {
        out.push(
            Metric::counter("fw_ipfix_records_total", "test")
                .with(&[], self.recs.lock().unwrap().len() as f64),
        );
    }
}

fn recorded() -> (State, Recorder) {
    let r = Recorder::default();
    (state(false).with_sink(Box::new(r.clone())), r)
}

fn recs(r: &Recorder) -> Vec<Rec> {
    r.recs.lock().unwrap().clone()
}

#[test]
fn new_flow() {
    let mut s = state(false);
    tick(&mut s, T0, &[grown(snat(1), 1000, 5000)], &[]);
    assert_eq!(bytes(&s, "lan_inet"), (1000.0, 5000.0));
    let m = s.metrics();
    assert_eq!(
        value(
            &m,
            "fw_flow_packets_total",
            &[("tag", "lan_inet"), ("direction", "reply")]
        ),
        50.0
    );
    assert_eq!(value(&m, "fw_flows_active", &[("tag", "lan_inet")]), 1.0);
    assert_eq!(value(&m, "fw_flows_active", &[("tag", "untagged")]), 0.0);
    assert_eq!(
        value(
            &m,
            "fw_flows_active_by_state",
            &[("proto", "tcp"), ("state", "established")]
        ),
        1.0
    );
    assert_eq!(
        value(
            &m,
            "fw_flows_active_by_state",
            &[("proto", "udp"), ("state", "assured")]
        ),
        0.0
    );
    assert_eq!(closed(&s, "lan_inet"), 0.0);
    assert_eq!(s.live(), 1);
}

#[test]
fn growth_across_dumps() {
    let (mut s, r) = recorded();
    let c = snat(1);
    tick(&mut s, T0, &[grown(c, 1000, 5000)], &[]);
    tick(&mut s, T0 + TICK, &[grown(c, 1000, 5000)], &[]);
    tick(&mut s, T0 + 2 * TICK, &[grown(c, 1500, 9000)], &[]);
    assert_eq!(bytes(&s, "lan_inet"), (1500.0, 9000.0));
    let start = c.start_ns / 1_000_000;
    assert_eq!(
        recs(&r),
        [
            Rec {
                id: 1,
                end: End::Interim,
                delta: [1000, 5000],
                start_ms: start,
                end_ms: T0
            },
            // The quiet tick emitted nothing; this record covers it.
            Rec {
                id: 1,
                end: End::Interim,
                delta: [500, 4000],
                start_ms: T0,
                end_ms: T0 + 2 * TICK
            },
        ]
    );
    assert_eq!(*r.flushes.lock().unwrap(), [T0, T0 + TICK, T0 + 2 * TICK]);
    assert_eq!(
        value(&s.metrics(), "fw_ipfix_records_total", &[]),
        2.0,
        "sink metrics published"
    );
}

#[test]
fn destroy_before_first_dump() {
    let (mut s, r) = recorded();
    let c = ended(grown(snat(1), 300, 700), T0 - 1000);
    s.destroyed(&c, T0);
    assert_eq!(bytes(&s, "lan_inet"), (300.0, 700.0));
    assert_eq!(closed(&s, "lan_inet"), 1.0);
    assert_eq!(durations(&s, "lan_inet"), 1);
    assert_eq!(
        recs(&r),
        [Rec {
            id: 1,
            end: End::Final,
            delta: [300, 700],
            start_ms: T0 - 5000,
            end_ms: T0 - 1000
        }]
    );
    assert_eq!(s.live(), 0);
}

#[test]
fn destroy_after_dumps() {
    let (mut s, r) = recorded();
    let c = snat(1);
    tick(&mut s, T0, &[grown(c, 100, 200)], &[]);
    tick(&mut s, T0 + TICK, &[grown(c, 250, 400)], &[]);
    s.destroyed(
        &ended(grown(c, 300, 450), T0 + TICK + 2000),
        T0 + TICK + 2100,
    );
    assert_eq!(bytes(&s, "lan_inet"), (300.0, 450.0));
    assert_eq!(closed(&s, "lan_inet"), 1.0);
    assert_eq!(
        recs(&r)[2],
        Rec {
            id: 1,
            end: End::Final,
            delta: [50, 50],
            start_ms: T0 + TICK,
            end_ms: T0 + TICK + 2000
        }
    );
    // Duration from the conntrack timestamps: 5 s before T0 to 17 s after.
    let m = s.metrics();
    let h = &m
        .iter()
        .find(|m| m.name == "fw_flow_duration_seconds")
        .unwrap()
        .histograms;
    let h = &h.iter().find(|(l, _)| l[0].1 == "lan_inet").unwrap().1;
    assert_eq!(h.sum, 22.0);
    tick(&mut s, T0 + 2 * TICK, &[], &[]);
    assert_eq!(s.live(), 0);
    assert_eq!(scalar(&s, "fw_flows_vanished_total"), 0.0);
}

#[test]
fn vanished_after_two_misses() {
    let mut s = state(false);
    tick(&mut s, T0, &[grown(snat(1), 100, 100)], &[]);
    tick(&mut s, T0 + TICK, &[], &[]);
    assert_eq!(
        (s.live(), scalar(&s, "fw_flows_vanished_total")),
        (1, 0.0),
        "one miss is tolerated"
    );
    tick(&mut s, T0 + 2 * TICK, &[], &[]);
    assert_eq!((s.live(), scalar(&s, "fw_flows_vanished_total")), (0, 1.0));
    assert_eq!(bytes(&s, "lan_inet"), (100.0, 100.0));
    assert_eq!(closed(&s, "lan_inet"), 0.0);
}

#[test]
fn late_destroy_of_vanished_flow_settles_from_last_seen() {
    let mut s = state(false);
    let c = snat(1);
    tick(&mut s, T0, &[grown(c, 100, 100)], &[]);
    tick(&mut s, T0 + TICK, &[], &[]);
    tick(&mut s, T0 + 2 * TICK, &[], &[]);
    s.destroyed(&ended(grown(c, 130, 160), T0), T0 + 3 * TICK);
    assert_eq!(bytes(&s, "lan_inet"), (130.0, 160.0));
    assert_eq!(closed(&s, "lan_inet"), 1.0);
}

#[test]
fn skipped_once_then_reappears_counted_once() {
    let mut s = state(false);
    let c = snat(1);
    tick(&mut s, T0, &[grown(c, 100, 100)], &[]);
    tick(&mut s, T0 + TICK, &[], &[]);
    tick(&mut s, T0 + 2 * TICK, &[grown(c, 400, 900)], &[]);
    assert_eq!(bytes(&s, "lan_inet"), (400.0, 900.0));
    assert_eq!(scalar(&s, "fw_flows_vanished_total"), 0.0);
    // Missing again twice in a row, it is now dropped.
    tick(&mut s, T0 + 3 * TICK, &[], &[]);
    assert_eq!(s.live(), 1);
}

#[test]
fn skipped_twice_then_reappears_counted_once() {
    let mut s = state(false);
    let c = snat(1);
    tick(&mut s, T0, &[grown(c, 100, 100)], &[]);
    tick(&mut s, T0 + TICK, &[], &[]);
    tick(&mut s, T0 + 2 * TICK, &[], &[]);
    tick(&mut s, T0 + 3 * TICK, &[grown(c, 400, 900)], &[]);
    assert_eq!(bytes(&s, "lan_inet"), (400.0, 900.0));
    assert_eq!(s.live(), 1);
}

#[test]
fn destroy_queued_during_dump_counted_once() {
    let mut s = state(false);
    let c = snat(1);
    tick(&mut s, T0, &[grown(c, 100, 100)], &[]);
    // Dumped at 200/300, destroyed at 220/330 before the dump finished.
    tick(
        &mut s,
        T0 + TICK,
        &[grown(c, 200, 300)],
        &[ended(grown(c, 220, 330), T0 + TICK)],
    );
    tick(&mut s, T0 + 2 * TICK, &[], &[]);
    tick(&mut s, T0 + 3 * TICK, &[], &[]);
    assert_eq!(bytes(&s, "lan_inet"), (220.0, 330.0));
    assert_eq!(closed(&s, "lan_inet"), 1.0);
    assert_eq!(scalar(&s, "fw_flows_vanished_total"), 0.0);
}

#[test]
fn dump_racing_the_deletion_does_not_resurrect() {
    let mut s = state(false);
    let c = grown(snat(1), 100, 100);
    // The destroy was read before the dump, which still returned the entry.
    s.destroyed(&ended(c, T0), T0);
    tick(&mut s, T0, &[c], &[]);
    assert_eq!((s.live(), bytes(&s, "lan_inet")), (0, (100.0, 100.0)));
    assert_eq!(
        value(&s.metrics(), "fw_flows_active", &[("tag", "lan_inet")]),
        0.0
    );
}

#[test]
fn id_reuse_with_different_tuple() {
    let mut s = state(false);
    let a = grown(snat(7), 100, 1000);
    let mut b = grown(snat(7), 10, 20);
    b.orig.sport = 40001;
    b.reply.dport = 40001;
    tick(&mut s, T0, &[a, b], &[]);
    assert_eq!(s.live(), 2);
    s.destroyed(&ended(grown(b, 15, 25), T0), T0);
    tick(&mut s, T0 + TICK, &[grown(a, 200, 2000)], &[]);
    assert_eq!(bytes(&s, "lan_inet"), (215.0, 2025.0));
    assert_eq!(s.live(), 1);
}

#[test]
fn duplicate_destroy_ignored() {
    let mut s = state(false);
    let c = ended(grown(snat(1), 300, 700), T0);
    s.destroyed(&c, T0);
    s.destroyed(&c, T0 + 5);
    tick(&mut s, T0 + TICK, &[], &[c]);
    assert_eq!(bytes(&s, "lan_inet"), (300.0, 700.0));
    assert_eq!(
        (closed(&s, "lan_inet"), durations(&s, "lan_inet")),
        (1.0, 1)
    );
}

#[test]
fn same_key_new_incarnation_counted_again() {
    // Recorded on 6.18: the same CTA_ID and tuple destroyed twice, the second
    // a later entry with its own start time and smaller counters.
    let mut s = state(false);
    let a = ended(grown(snat(1), 13556, 0), T0);
    let mut b = ended(grown(snat(1), 472, 0), T0 + 60_000);
    b.start_ns = (T0 + 30_000) * 1_000_000;
    s.destroyed(&a, T0);
    s.destroyed(&b, T0 + 60_000);
    assert_eq!(bytes(&s, "lan_inet"), (14028.0, 0.0));
    assert_eq!(closed(&s, "lan_inet"), 2.0);
}

#[test]
fn new_incarnation_replacing_a_live_entry() {
    // The first entry's destroy was lost; the dump finds a later one.
    let mut s = state(false);
    let a = grown(snat(1), 500, 500);
    let mut b = grown(snat(1), 50, 50);
    b.start_ns += 60_000_000_000;
    tick(&mut s, T0, &[a], &[]);
    tick(&mut s, T0 + TICK, &[b], &[]);
    assert_eq!(bytes(&s, "lan_inet"), (550.0, 550.0));
    assert_eq!(scalar(&s, "fw_flows_vanished_total"), 1.0);
}

#[test]
fn zero_counter_entry_without_timestamps() {
    let (mut s, r) = recorded();
    let mut c = snat(1);
    c.start_ns = 0;
    tick(&mut s, T0, &[c], &[]);
    assert_eq!(bytes(&s, "lan_inet"), (0.0, 0.0));
    assert_eq!(
        value(&s.metrics(), "fw_flows_active", &[("tag", "lan_inet")]),
        1.0
    );
    assert!(recs(&r).is_empty(), "nothing grew");
    s.destroyed(&c, T0 + 1000);
    assert_eq!(closed(&s, "lan_inet"), 1.0);
    assert_eq!(durations(&s, "lan_inet"), 0, "no timestamps, no duration");
    assert_eq!(
        recs(&r),
        [Rec {
            id: 1,
            end: End::Final,
            delta: [0, 0],
            start_ms: T0,
            end_ms: T0 + 1000
        }],
        "the flow's end is still reported, from first sight"
    );
}

#[test]
fn dnat_host_attribution() {
    let mut s = state(true);
    let c = Conn {
        orig: tuple("198.51.100.9", 51000, "203.0.113.7", 443),
        reply: tuple("10.50.0.35", 443, "198.51.100.9", 51000),
        mark: 0x20,
        ..grown(snat(1), 100, 900)
    };
    tick(&mut s, T0, &[c], &[]);
    let m = s.metrics();
    let l = [
        ("host", "pitcairn"),
        ("net", "lan"),
        ("tag", "portfwd"),
        ("direction", "reply"),
    ];
    assert_eq!(value(&m, "fw_host_bytes_total", &l), 900.0);
}

#[test]
fn hairpin_attributed_to_client() {
    let mut s = state(true);
    let c = Conn {
        orig: tuple("10.70.0.20", 51000, "203.0.113.7", 443),
        reply: tuple("10.50.0.35", 443, "10.50.0.1", 51000),
        mark: 0x20,
        ..grown(snat(1), 100, 900)
    };
    tick(&mut s, T0, &[c], &[]);
    let m = s.metrics();
    let l = [
        ("host", "10.70.0.20"),
        ("net", "iot"),
        ("tag", "portfwd"),
        ("direction", "orig"),
    ];
    assert_eq!(value(&m, "fw_host_bytes_total", &l), 100.0);
    let hosts = &m
        .iter()
        .find(|m| m.name == "fw_host_bytes_total")
        .unwrap()
        .samples;
    assert!(hosts.iter().all(|(l, _)| l[0].1 != "pitcairn"));
}

#[test]
fn untagged_is_the_firewall_and_unknown_marks_are_bounded() {
    let mut s = state(true);
    let fw = Conn {
        mark: 0,
        ..grown(snat(1), 10, 20)
    };
    let odd = Conn {
        mark: 0x63,
        ..grown(snat(2), 1, 1)
    };
    let big = Conn {
        mark: 0x1234,
        ..grown(snat(3), 2, 2)
    };
    let bigger = Conn {
        mark: 0x5678,
        ..grown(snat(4), 3, 3)
    };
    tick(&mut s, T0, &[fw, odd, big, bigger], &[]);
    let m = s.metrics();
    let l = [
        ("host", "bermuda"),
        ("net", "self"),
        ("tag", "untagged"),
        ("direction", "orig"),
    ];
    assert_eq!(value(&m, "fw_host_bytes_total", &l), 10.0);
    assert_eq!(bytes(&s, "unknown_0x63"), (1.0, 1.0));
    assert_eq!(bytes(&s, "unknown_other"), (5.0, 5.0));
}

#[test]
fn host_metrics_off() {
    let mut s = state(false);
    tick(&mut s, T0, &[grown(snat(1), 10, 20)], &[]);
    assert!(s.metrics().iter().all(|m| !m.name.starts_with("fw_host_")));
}

#[test]
fn failed_dump_skips_the_sweep() {
    let mut s = state(false);
    tick(&mut s, T0, &[grown(snat(1), 10, 20)], &[]);
    for i in 1..4 {
        s.begin_dump();
        s.abort_dump(T0 + i * TICK);
    }
    assert_eq!(s.live(), 1);
    assert_eq!(
        value(&s.metrics(), "fw_flows_active", &[("tag", "lan_inet")]),
        1.0,
        "last complete dump"
    );
}

#[test]
fn offloaded_and_other_states() {
    let mut s = state(false);
    let off = Conn {
        status: IPS_SEEN_REPLY | IPS_ASSURED | IPS_OFFLOAD,
        ..snat(1)
    };
    let udp = |id, status| Conn {
        orig: Tuple {
            proto: IPPROTO_UDP,
            ..snat(id).orig
        },
        status,
        tcp_state: None,
        ..snat(id)
    };
    tick(&mut s, T0, &[off, udp(2, 0), udp(3, IPS_SEEN_REPLY)], &[]);
    let m = s.metrics();
    assert_eq!(value(&m, "fw_flows_offloaded", &[]), 1.0);
    assert_eq!(
        value(
            &m,
            "fw_flows_active_by_state",
            &[("proto", "udp"), ("state", "unreplied")]
        ),
        1.0
    );
    assert_eq!(
        value(
            &m,
            "fw_flows_active_by_state",
            &[("proto", "udp"), ("state", "replied")]
        ),
        1.0
    );
}

#[test]
fn counters_for_loss_and_ipv6() {
    let mut s = state(false);
    s.events_lost();
    s.ipv6_skipped();
    s.ipv6_skipped();
    s.decode_error();
    assert_eq!(scalar(&s, "fw_flow_events_lost_total"), 1.0);
    assert_eq!(scalar(&s, "fw_flow_ipv6_skipped_total"), 2.0);
    assert_eq!(scalar(&s, "fw_flow_decode_errors_total"), 1.0);
}

fn fixture(name: &str) -> Vec<(Kind, Option<Conn>)> {
    let p = format!(
        "{}/tests/fixtures/ctnetlink/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let buf = std::fs::read(&p).unwrap();
    Msgs::new(&buf)
        .filter_map(|m| match m.unwrap() {
            Msg::Data(m) => {
                let (k, e) = ct::decode(&m).unwrap();
                Some((
                    k,
                    match e {
                        Entry::V4(c) => Some(c),
                        _ => None,
                    },
                ))
            }
            _ => None,
        })
        .collect()
}

/// The recorded dump, then the recorded destroys, then two empty dumps.
/// Totals must equal each conntrack entry's final counters exactly once.
#[test]
fn recorded_fixture() {
    let r = Recorder::default();
    let mut s = State::new(Config {
        tags: vec![],
        hosts: vec![],
        nets: parse_nets("192.168.64.0/24 lan 2\n").unwrap(),
        host_metrics: true,
        interval: Duration::from_secs(15),
    })
    .with_sink(Box::new(r.clone()));
    let dump = fixture("dump.bin");
    let events = fixture("events.bin");

    // The reference: last counters of each entry (key and start time).
    let mut want: HashMap<(u32, Tuple, u64), [Counter; 2]> = HashMap::new();
    tick(&mut s, T0, &[], &[]);
    s.begin_dump();
    for (_, c) in &dump {
        let c = c.unwrap();
        want.insert((c.id, c.orig, c.start_ns), c.counters);
        s.dumped(&c, T0 + TICK);
    }
    s.finish_dump(T0 + TICK);
    let (mut v4, mut v6) = (0, 0);
    for (k, c) in &events {
        assert_eq!(*k, Kind::Destroy);
        match c {
            Some(c) => {
                v4 += 1;
                want.insert((c.id, c.orig, c.start_ns), c.counters);
                s.destroyed(c, T0 + TICK + 1);
            }
            None => {
                v6 += 1;
                s.ipv6_skipped();
            }
        }
    }
    tick(&mut s, T0 + 2 * TICK, &[], &[]);
    tick(&mut s, T0 + 3 * TICK, &[], &[]);

    let sum = |d: usize| want.values().map(|c| c[d].bytes).sum::<u64>() as f64;
    assert_eq!(bytes(&s, "untagged"), (sum(ORIG), sum(REPLY)));
    assert_eq!(closed(&s, "untagged"), v4 as f64);
    assert_eq!(durations(&s, "untagged"), v4);
    assert_eq!(scalar(&s, "fw_flow_ipv6_skipped_total"), v6 as f64);
    let destroyed = events
        .iter()
        .filter_map(|(_, c)| c.map(|c| (c.id, c.orig)))
        .collect::<Vec<_>>();
    let undestroyed = dump
        .iter()
        .filter(|(_, c)| !destroyed.contains(&(c.unwrap().id, c.unwrap().orig)))
        .count();
    assert_eq!(scalar(&s, "fw_flows_vanished_total"), undestroyed as f64);
    assert_eq!(s.live(), 0);

    // The sink saw the same bytes, each flow ending with one final record.
    let recs = recs(&r);
    let sink: u64 = recs.iter().map(|r| r.delta[0]).sum();
    assert_eq!(sink as f64, sum(ORIG));
    assert_eq!(
        recs.iter().filter(|r| r.end == End::Final).count() as u64,
        v4
    );
    assert!(recs.iter().all(|r| r.start_ms <= r.end_ms));
}
