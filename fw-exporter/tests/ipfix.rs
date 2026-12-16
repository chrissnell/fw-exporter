use std::net::{Ipv4Addr, SocketAddrV4};

use fw_exporter::ipfix::{
    Counters, Direction, Encoder, EndReason, Flow, Full, Iface, RECORD_LEN, Record, Span,
    TEMPLATE_ID, Tuple,
};

const HEADER: usize = 16;
const DATA: usize = HEADER + 4;

// Byte offsets inside one data record.
const SRC: usize = 0;
const DST: usize = 4;
const SPORT: usize = 9;
const DPORT: usize = 11;
const START: usize = 29;
const END: usize = 37;
const NAT_SRC: usize = 55;
const NAT_SPORT: usize = 59;
const NAT_DST: usize = 61;
const NAT_DPORT: usize = 65;
const REASON: usize = 67;
const DIRECTION: usize = 68;

/// A minimal RFC 7011 reader that learns the template from the wire, so the
/// round trip checks the template and the record layout against each other.
#[derive(Default)]
struct Decoder {
    template: Option<Vec<(u16, u16)>>,
}

#[derive(Debug)]
struct Message {
    export: u32,
    seq: u32,
    domain: u32,
    templates: usize,
    records: Vec<Record>,
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes(b[..2].try_into().unwrap())
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[..4].try_into().unwrap())
}

fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes(b[..8].try_into().unwrap())
}

fn ip(b: &[u8]) -> Ipv4Addr {
    Ipv4Addr::new(b[0], b[1], b[2], b[3])
}

impl Decoder {
    fn decode(&mut self, b: &[u8]) -> Message {
        assert!(b.len() <= 1400);
        assert_eq!(be16(b), 10, "version");
        assert_eq!(be16(&b[2..]) as usize, b.len(), "message length");
        let mut msg = Message {
            export: be32(&b[4..]),
            seq: be32(&b[8..]),
            domain: be32(&b[12..]),
            templates: 0,
            records: Vec::new(),
        };
        let mut at = HEADER;
        while at < b.len() {
            let (id, len) = (be16(&b[at..]), be16(&b[at + 2..]) as usize);
            assert!(len >= 4 && at + len <= b.len(), "set overruns message");
            let body = &b[at + 4..at + len];
            match id {
                2 => {
                    assert_eq!(be16(body), TEMPLATE_ID);
                    let n = be16(&body[2..]) as usize;
                    assert_eq!(body.len(), 4 + 4 * n, "one template per set");
                    let fields = body[4..]
                        .chunks(4)
                        .map(|f| (be16(f), be16(&f[2..])))
                        .collect();
                    self.template = Some(fields);
                    msg.templates += 1;
                }
                TEMPLATE_ID => {
                    let t = self.template.as_ref().expect("data before template");
                    let rec_len: usize = t.iter().map(|&(_, l)| l as usize).sum();
                    assert_eq!(body.len() % rec_len, 0, "data set padding");
                    msg.records
                        .extend(body.chunks(rec_len).map(|r| record(t, r)));
                }
                _ => panic!("unexpected set {id}"),
            }
            at += len;
        }
        msg
    }
}

fn record(template: &[(u16, u16)], mut b: &[u8]) -> Record {
    let mut r = Record {
        src: Ipv4Addr::UNSPECIFIED,
        dst: Ipv4Addr::UNSPECIFIED,
        proto: 0,
        sport: 0,
        dport: 0,
        octets: 0,
        packets: 0,
        start_ms: 0,
        end_ms: 0,
        ingress: 0,
        egress: 0,
        vlan: 0,
        nat_src: Ipv4Addr::UNSPECIFIED,
        nat_sport: 0,
        nat_dst: Ipv4Addr::UNSPECIFIED,
        nat_dport: 0,
        reason: EndReason::IdleTimeout,
        direction: Direction::Ingress,
    };
    for &(id, len) in template {
        let (v, rest) = b.split_at(len as usize);
        b = rest;
        match id {
            8 => r.src = ip(v),
            12 => r.dst = ip(v),
            4 => r.proto = v[0],
            7 => r.sport = be16(v),
            11 => r.dport = be16(v),
            1 => r.octets = be64(v),
            2 => r.packets = be64(v),
            152 => r.start_ms = be64(v),
            153 => r.end_ms = be64(v),
            10 => r.ingress = be32(v),
            14 => r.egress = be32(v),
            58 => r.vlan = be16(v),
            225 => r.nat_src = ip(v),
            227 => r.nat_sport = be16(v),
            226 => r.nat_dst = ip(v),
            228 => r.nat_dport = be16(v),
            136 => {
                r.reason = match v[0] {
                    1 => EndReason::IdleTimeout,
                    2 => EndReason::ActiveTimeout,
                    3 => EndReason::EndOfFlowDetected,
                    x => panic!("flowEndReason {x}"),
                }
            }
            61 => {
                r.direction = match v[0] {
                    0 => Direction::Ingress,
                    1 => Direction::Egress,
                    x => panic!("flowDirection {x}"),
                }
            }
            34 => assert_eq!(be32(v), 1, "samplingInterval"),
            _ => panic!("unexpected IE {id}"),
        }
    }
    assert!(b.is_empty());
    r
}

fn tuple(src: &str, dst: &str) -> Tuple {
    let (s, d): (SocketAddrV4, SocketAddrV4) = (src.parse().unwrap(), dst.parse().unwrap());
    Tuple {
        src: *s.ip(),
        dst: *d.ip(),
        sport: s.port(),
        dport: d.port(),
    }
}

const LAN: Iface = Iface { index: 2, vlan: 10 };
const WAN: Iface = Iface { index: 1, vlan: 0 };

fn flow(orig: Tuple, reply: Tuple, client: Iface, server: Iface) -> Flow {
    Flow {
        proto: 6,
        orig,
        reply,
        client,
        server,
    }
}

fn sample(i: u64) -> Record {
    Record {
        src: Ipv4Addr::new(192, 168, 1, (i % 250) as u8 + 1),
        dst: Ipv4Addr::new(93, 184, 216, 34),
        proto: 17,
        sport: 40000 + i as u16,
        dport: 53,
        octets: 1000 * i + 1,
        packets: i + 1,
        start_ms: 1_765_000_000_000 + i,
        end_ms: 1_765_000_015_000 + i,
        ingress: 2,
        egress: 1,
        vlan: 10,
        nat_src: Ipv4Addr::new(203, 0, 113, 5),
        nat_sport: 61000 + i as u16,
        nat_dst: Ipv4Addr::new(93, 184, 216, 34),
        nat_dport: 53,
        reason: EndReason::ActiveTimeout,
        direction: Direction::Ingress,
    }
}

#[test]
fn record_len_matches_template() {
    assert_eq!(RECORD_LEN, 73);
}

#[test]
fn golden_template() {
    let mut enc = Encoder::new(7);
    enc.push_template().unwrap();
    let msg = enc.finish(0x6940_0000).unwrap();
    #[rustfmt::skip]
    let want: &[u8] = &[
        // Message header: version 10, length 100, export time, sequence 0, domain 7.
        0x00, 0x0a, 0x00, 0x64,
        0x69, 0x40, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x07,
        // Template set: id 2, length 84; template 256 with 19 fields.
        0x00, 0x02, 0x00, 0x54,
        0x01, 0x00, 0x00, 0x13,
        0x00, 0x08, 0x00, 0x04, // sourceIPv4Address
        0x00, 0x0c, 0x00, 0x04, // destinationIPv4Address
        0x00, 0x04, 0x00, 0x01, // protocolIdentifier
        0x00, 0x07, 0x00, 0x02, // sourceTransportPort
        0x00, 0x0b, 0x00, 0x02, // destinationTransportPort
        0x00, 0x01, 0x00, 0x08, // octetDeltaCount
        0x00, 0x02, 0x00, 0x08, // packetDeltaCount
        0x00, 0x98, 0x00, 0x08, // flowStartMilliseconds
        0x00, 0x99, 0x00, 0x08, // flowEndMilliseconds
        0x00, 0x0a, 0x00, 0x04, // ingressInterface
        0x00, 0x0e, 0x00, 0x04, // egressInterface
        0x00, 0x3a, 0x00, 0x02, // vlanId
        0x00, 0xe1, 0x00, 0x04, // postNATSourceIPv4Address
        0x00, 0xe3, 0x00, 0x02, // postNAPTSourceTransportPort
        0x00, 0xe2, 0x00, 0x04, // postNATDestinationIPv4Address
        0x00, 0xe4, 0x00, 0x02, // postNAPTDestinationTransportPort
        0x00, 0x88, 0x00, 0x01, // flowEndReason
        0x00, 0x3d, 0x00, 0x01, // flowDirection
        0x00, 0x22, 0x00, 0x04, // samplingInterval
    ];
    assert_eq!(msg, want);
}

#[test]
fn golden_record() {
    let f = flow(
        tuple("192.168.1.10:50000", "93.184.216.34:443"),
        tuple("93.184.216.34:443", "203.0.113.5:61000"),
        LAN,
        WAN,
    );
    let [orig, _] = f.records(
        Counters {
            octets: 0x0102,
            packets: 3,
        },
        Counters::default(),
        Span::closed(0x0000_019a_0000_0000, 0x0000_019a_0000_1000, 6),
    );
    let mut enc = Encoder::new(0);
    enc.push(&orig).unwrap();
    let msg = enc.finish(0).unwrap();
    #[rustfmt::skip]
    let want: &[u8] = &[
        0x00, 0x0a, 0x00, 0x5d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0x01, 0x00, 0x00, 0x4d,                         // data set 256, length 77
        192, 168, 1, 10,                                // src
        93, 184, 216, 34,                               // dst
        6,                                              // proto
        0xc3, 0x50,                                     // sport 50000
        0x01, 0xbb,                                     // dport 443
        0, 0, 0, 0, 0, 0, 0x01, 0x02,                   // octets
        0, 0, 0, 0, 0, 0, 0, 3,                         // packets
        0, 0, 0x01, 0x9a, 0, 0, 0, 0,                   // start
        0, 0, 0x01, 0x9a, 0, 0, 0x10, 0,                // end
        0, 0, 0, 2,                                     // ingress
        0, 0, 0, 1,                                     // egress
        0, 10,                                          // vlan
        203, 0, 113, 5,                                 // NAT src
        0xee, 0x48,                                     // NAT sport 61000
        93, 184, 216, 34,                               // NAT dst
        0x01, 0xbb,                                     // NAT dport 443
        3,                                              // endOfFlowDetected
        0,                                              // ingress
        0, 0, 0, 1,                                     // samplingInterval
    ];
    assert_eq!(msg, want);
}

#[test]
fn round_trip() {
    let mut enc = Encoder::new(42);
    enc.push_template().unwrap();
    let sent: Vec<Record> = (0..5).map(sample).collect();
    for r in &sent {
        enc.push(r).unwrap();
    }
    assert_eq!(enc.records(), 5);
    let mut dec = Decoder::default();
    let msg = dec.decode(enc.finish(1_765_000_020).unwrap());
    assert_eq!(msg.export, 1_765_000_020);
    assert_eq!(msg.domain, 42);
    assert_eq!(msg.templates, 1);
    assert_eq!(msg.records, sent);
}

#[test]
fn empty_message_is_not_sent() {
    let mut enc = Encoder::new(0);
    assert!(enc.is_empty());
    assert!(enc.finish(0).is_none());
    assert_eq!(enc.sequence(), 0);
}

#[test]
fn template_after_records_starts_a_new_set() {
    let mut enc = Encoder::new(0);
    enc.push(&sample(0)).unwrap();
    enc.push_template().unwrap();
    enc.push(&sample(1)).unwrap();
    let mut dec = Decoder::default();
    // The first data set precedes any template in this message, so seed the
    // decoder from a template-only message first.
    let mut seed = Encoder::new(0);
    seed.push_template().unwrap();
    dec.decode(seed.finish(0).unwrap());
    let msg = dec.decode(enc.finish(0).unwrap());
    assert_eq!(msg.templates, 1);
    assert_eq!(msg.records, [sample(0), sample(1)]);
}

#[test]
fn full_message_splits() {
    let mut enc = Encoder::new(0);
    let mut dec = Decoder::default();
    let mut got = Vec::new();
    let mut sizes = Vec::new();
    enc.push_template().unwrap();
    for i in 0..40 {
        let r = sample(i);
        if enc.push(&r) == Err(Full) {
            sizes.push(enc.records());
            got.extend(dec.decode(enc.finish(0).unwrap()).records);
            enc.push_template().unwrap();
            enc.push(&r).unwrap();
        }
    }
    sizes.push(enc.records());
    got.extend(dec.decode(enc.finish(0).unwrap()).records);

    // (1400 - 16 header - 84 template - 4 set header) / 73 = 17 per message.
    assert_eq!(sizes, [17, 17, 6]);
    assert_eq!(got, (0..40).map(sample).collect::<Vec<_>>());
}

#[test]
fn full_message_without_template() {
    let mut enc = Encoder::new(0);
    let mut n = 0;
    while enc.push(&sample(n)).is_ok() {
        n += 1;
    }
    // (1400 - 16 - 4) / 73 = 18.
    assert_eq!(n, 18);
    assert_eq!(enc.push_template(), Err(Full));
    assert_eq!(enc.finish(0).unwrap().len(), DATA + 18 * RECORD_LEN);
    enc.push_template().unwrap();
    enc.push(&sample(n)).unwrap();
}

#[test]
fn sequence_counts_data_records() {
    let mut enc = Encoder::new(0);
    let mut dec = Decoder::default();
    let mut seqs = Vec::new();
    for batch in [3, 0, 5, 1] {
        enc.push_template().unwrap();
        for i in 0..batch {
            enc.push(&sample(i)).unwrap();
        }
        seqs.push(dec.decode(enc.finish(0).unwrap()).seq);
    }
    // A template-only message carries the current count and doesn't advance it.
    assert_eq!(seqs, [0, 3, 3, 8]);
    assert_eq!(enc.sequence(), 9);
}

/// Encodes a flow's pair and checks the address fields of each record, as
/// bytes on the wire, against the plan's NAT table:
/// (src, dst, NAT src, NAT dst) per record.
fn check_nat(f: &Flow, want: [[&str; 4]; 2]) {
    let pair = f.records(
        Counters {
            octets: 100,
            packets: 1,
        },
        Counters {
            octets: 2000,
            packets: 2,
        },
        Span::interim(1000, 2000),
    );
    let mut enc = Encoder::new(0);
    for r in &pair {
        enc.push(r).unwrap();
    }
    let msg = enc.finish(0).unwrap();
    for (i, w) in want.iter().enumerate() {
        let rec = &msg[DATA + i * RECORD_LEN..][..RECORD_LEN];
        let field = |addr: usize, port: usize| {
            SocketAddrV4::new(ip(&rec[addr..]), be16(&rec[port..])).to_string()
        };
        let got = [
            field(SRC, SPORT),
            field(DST, DPORT),
            field(NAT_SRC, NAT_SPORT),
            field(NAT_DST, NAT_DPORT),
        ];
        assert_eq!(got, *w, "record {i}");
        assert_eq!(rec[DIRECTION], Direction::Ingress as u8);
    }
    assert_eq!(
        (pair[0].ingress, pair[0].egress),
        (f.client.index, f.server.index)
    );
    assert_eq!(
        (pair[1].ingress, pair[1].egress),
        (f.server.index, f.client.index)
    );
    assert_eq!((pair[0].vlan, pair[1].vlan), (f.client.vlan, f.server.vlan));
    assert_eq!((pair[0].octets, pair[1].octets), (100, 2000));
}

#[test]
fn nat_snat() {
    // LAN client masqueraded behind the WAN address.
    let f = flow(
        tuple("192.168.1.10:50000", "93.184.216.34:443"),
        tuple("93.184.216.34:443", "203.0.113.5:61000"),
        LAN,
        WAN,
    );
    check_nat(
        &f,
        [
            [
                "192.168.1.10:50000",
                "93.184.216.34:443",
                "203.0.113.5:61000",
                "93.184.216.34:443",
            ],
            [
                "93.184.216.34:443",
                "192.168.1.10:50000",
                "93.184.216.34:443",
                "203.0.113.5:61000",
            ],
        ],
    );
}

#[test]
fn nat_dnat() {
    // Port forward: WAN 8080 to a LAN server on 80.
    let f = flow(
        tuple("198.51.100.7:40000", "203.0.113.5:8080"),
        tuple("192.168.1.20:80", "198.51.100.7:40000"),
        WAN,
        LAN,
    );
    check_nat(
        &f,
        [
            [
                "198.51.100.7:40000",
                "192.168.1.20:80",
                "198.51.100.7:40000",
                "203.0.113.5:8080",
            ],
            [
                "192.168.1.20:80",
                "198.51.100.7:40000",
                "203.0.113.5:8080",
                "198.51.100.7:40000",
            ],
        ],
    );
}

#[test]
fn nat_hairpin() {
    // LAN client reaches the port forward via the WAN address; the router
    // also masquerades it so the server replies through the router.
    let f = flow(
        tuple("192.168.1.10:50000", "203.0.113.5:8080"),
        tuple("192.168.1.20:80", "192.168.1.1:50000"),
        LAN,
        LAN,
    );
    check_nat(
        &f,
        [
            [
                "192.168.1.10:50000",
                "192.168.1.20:80",
                "192.168.1.1:50000",
                "203.0.113.5:8080",
            ],
            [
                "192.168.1.20:80",
                "192.168.1.10:50000",
                "203.0.113.5:8080",
                "192.168.1.1:50000",
            ],
        ],
    );
}

#[test]
fn nat_none() {
    // Routed between internal nets: NAT fields equal the main fields.
    let f = flow(
        tuple("192.168.1.10:50000", "10.20.0.5:22"),
        tuple("10.20.0.5:22", "192.168.1.10:50000"),
        LAN,
        Iface { index: 5, vlan: 20 },
    );
    check_nat(
        &f,
        [
            [
                "192.168.1.10:50000",
                "10.20.0.5:22",
                "192.168.1.10:50000",
                "10.20.0.5:22",
            ],
            [
                "10.20.0.5:22",
                "192.168.1.10:50000",
                "10.20.0.5:22",
                "192.168.1.10:50000",
            ],
        ],
    );
}

#[test]
fn interim_start_times() {
    let tcp = flow(
        tuple("192.168.1.10:50000", "93.184.216.34:443"),
        tuple("93.184.216.34:443", "203.0.113.5:61000"),
        LAN,
        WAN,
    );
    let udp = Flow { proto: 17, ..tcp };
    let c = Counters {
        octets: 1,
        packets: 1,
    };
    let (born, tick1, tick2, gone) = (
        1_765_000_003_250,
        1_765_000_015_000,
        1_765_000_030_000,
        1_765_000_031_500,
    );

    // First interim starts at the flow's start, later ones at the previous
    // record's end, and the final one at the last interim end.
    let spans = [
        (
            tcp,
            Span::interim(born, tick1),
            born,
            tick1,
            EndReason::ActiveTimeout,
        ),
        (
            tcp,
            Span::interim(tick1, tick2),
            tick1,
            tick2,
            EndReason::ActiveTimeout,
        ),
        (
            tcp,
            Span::closed(tick2, gone, 6),
            tick2,
            gone,
            EndReason::EndOfFlowDetected,
        ),
        (
            udp,
            Span::closed(tick2, gone, 17),
            tick2,
            gone,
            EndReason::IdleTimeout,
        ),
    ];
    let mut enc = Encoder::new(0);
    for (f, span, ..) in spans {
        for r in f.records(c, c, span) {
            enc.push(&r).unwrap();
        }
    }
    let msg = enc.finish(0).unwrap();
    for (i, &(_, _, start, end, reason)) in spans.iter().enumerate() {
        for dir in 0..2 {
            let rec = &msg[DATA + (2 * i + dir) * RECORD_LEN..][..RECORD_LEN];
            assert_eq!(rec[START..START + 8], start.to_be_bytes(), "span {i}");
            assert_eq!(rec[END..END + 8], end.to_be_bytes(), "span {i}");
            assert_eq!(rec[REASON], reason as u8, "span {i}");
        }
    }
}

// The exporter: conntrack entries to records, and records to datagrams.

mod export {
    use super::{Decoder, Message};
    use fw_exporter::config::parse_nets;
    use fw_exporter::ct::{Conn, Counter, Tuple};
    use fw_exporter::flows::{End, Record as Delta, Sink};
    use fw_exporter::ipfix::exporter::{
        Exporter, Interfaces, TEMPLATE_REFRESH, Transport, records,
    };
    use fw_exporter::ipfix::{Direction, EndReason, Record};
    use fw_exporter::metrics::Metric;
    use std::io;
    use std::net::{SocketAddrV4, UdpSocket};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const NETS: &str = "0.0.0.0/0 wan 1\n10.50.0.0/24 lan 2\n10.50.11.0/24 guest 11 11\n";
    const T0: u64 = 1_800_000_000_000;

    fn ifs() -> Interfaces {
        Interfaces::new(&parse_nets(NETS).unwrap())
    }

    fn ct(proto: u8, src: &str, dst: &str) -> Tuple {
        let (s, d): (SocketAddrV4, SocketAddrV4) = (src.parse().unwrap(), dst.parse().unwrap());
        Tuple {
            src: *s.ip(),
            dst: *d.ip(),
            proto,
            sport: s.port(),
            dport: d.port(),
        }
    }

    fn conn(proto: u8, orig: (&str, &str), reply: (&str, &str)) -> Conn {
        Conn {
            id: 1,
            orig: ct(proto, orig.0, orig.1),
            reply: ct(proto, reply.0, reply.1),
            mark: 1,
            status: 0,
            counters: [Counter::default(); 2],
            start_ns: 0,
            stop_ns: 0,
            tcp_state: None,
        }
    }

    fn ctr(bytes: u64, packets: u64) -> Counter {
        Counter { packets, bytes }
    }

    fn delta(c: &Conn, orig: Counter, reply: Counter, end: End) -> Delta<'_> {
        Delta {
            conn: c,
            delta: [orig, reply],
            start_ms: T0,
            end_ms: T0 + 15_000,
            end,
        }
    }

    /// The fields the mapping decides: endpoints, NAT endpoints,
    /// ingress > egress interface, VLAN.
    fn show(r: &Record) -> String {
        format!(
            "{}:{} > {}:{} nat {}:{} > {}:{} if {}>{} vlan {}",
            r.src,
            r.sport,
            r.dst,
            r.dport,
            r.nat_src,
            r.nat_sport,
            r.nat_dst,
            r.nat_dport,
            r.ingress,
            r.egress,
            r.vlan
        )
    }

    fn both(c: &Conn) -> [Record; 2] {
        let r = records(&ifs(), &delta(c, ctr(100, 2), ctr(5000, 4), End::Interim));
        r.map(Option::unwrap)
    }

    #[test]
    fn snat() {
        let c = conn(
            6,
            ("10.50.0.20:40000", "1.1.1.1:443"),
            ("1.1.1.1:443", "203.0.113.7:40000"),
        );
        let [o, r] = both(&c);
        assert_eq!(
            show(&o),
            "10.50.0.20:40000 > 1.1.1.1:443 nat 203.0.113.7:40000 > 1.1.1.1:443 if 2>1 vlan 0"
        );
        assert_eq!(
            show(&r),
            "1.1.1.1:443 > 10.50.0.20:40000 nat 1.1.1.1:443 > 203.0.113.7:40000 if 1>2 vlan 0"
        );
        assert_eq!(
            (o.octets, o.packets, r.octets, r.packets),
            (100, 2, 5000, 4)
        );
        assert_eq!((o.proto, o.start_ms, o.end_ms), (6, T0, T0 + 15_000));
        assert_eq!(o.reason, EndReason::ActiveTimeout);
        assert_eq!(r.direction, Direction::Ingress);
    }

    #[test]
    fn dnat() {
        let c = conn(
            6,
            ("198.51.100.9:5555", "203.0.113.7:8443"),
            ("10.50.11.5:443", "198.51.100.9:5555"),
        );
        let [o, r] = both(&c);
        assert_eq!(
            show(&o),
            "198.51.100.9:5555 > 10.50.11.5:443 nat 198.51.100.9:5555 > 203.0.113.7:8443 if 1>11 vlan 0"
        );
        assert_eq!(
            show(&r),
            "10.50.11.5:443 > 198.51.100.9:5555 nat 203.0.113.7:8443 > 198.51.100.9:5555 if 11>1 vlan 11"
        );
    }

    #[test]
    fn hairpin() {
        let c = conn(
            6,
            ("10.50.0.20:40000", "203.0.113.7:8443"),
            ("10.50.11.5:443", "10.50.0.1:40000"),
        );
        let [o, r] = both(&c);
        assert_eq!(
            show(&o),
            "10.50.0.20:40000 > 10.50.11.5:443 nat 10.50.0.1:40000 > 203.0.113.7:8443 if 2>11 vlan 0"
        );
        assert_eq!(
            show(&r),
            "10.50.11.5:443 > 10.50.0.20:40000 nat 203.0.113.7:8443 > 10.50.0.1:40000 if 11>2 vlan 11"
        );
    }

    #[test]
    fn no_nat() {
        let c = conn(
            17,
            ("10.50.11.5:5353", "10.50.0.20:53"),
            ("10.50.0.20:53", "10.50.11.5:5353"),
        );
        let [o, r] = both(&c);
        assert_eq!(
            show(&o),
            "10.50.11.5:5353 > 10.50.0.20:53 nat 10.50.11.5:5353 > 10.50.0.20:53 if 11>2 vlan 11"
        );
        assert_eq!(
            show(&r),
            "10.50.0.20:53 > 10.50.11.5:5353 nat 10.50.0.20:53 > 10.50.11.5:5353 if 2>11 vlan 0"
        );
    }

    #[test]
    fn icmp_ports_carry_type_and_code() {
        // Echo request (8/0) with id 77, rewritten to 900 by SNAT; reply 0/0.
        let mut c = conn(
            1,
            ("10.50.0.20:77", "1.1.1.1:0"),
            ("1.1.1.1:900", "203.0.113.7:0"),
        );
        c.orig.dport = 8 << 8;
        let [o, r] = both(&c);
        assert_eq!(
            show(&o),
            "10.50.0.20:0 > 1.1.1.1:2048 nat 203.0.113.7:0 > 1.1.1.1:0 if 2>1 vlan 0"
        );
        assert_eq!(
            show(&r),
            "1.1.1.1:0 > 10.50.0.20:0 nat 1.1.1.1:0 > 203.0.113.7:0 if 1>2 vlan 0"
        );
    }

    #[test]
    fn zero_deltas_are_skipped() {
        let c = conn(
            17,
            ("10.50.0.20:5000", "1.1.1.1:53"),
            ("1.1.1.1:53", "203.0.113.7:5000"),
        );
        let z = Counter::default();
        let one = |o, r, end| records(&ifs(), &delta(&c, o, r, end)).map(|r| r.is_some());
        assert_eq!(one(ctr(60, 1), z, End::Interim), [true, false]);
        assert_eq!(one(z, ctr(60, 1), End::Interim), [false, true]);
        assert_eq!(
            one(z, z, End::Final),
            [false, false],
            "a bare end carries nothing"
        );
        let [o, _] = records(&ifs(), &delta(&c, ctr(60, 1), z, End::Final));
        assert_eq!(o.unwrap().reason, EndReason::IdleTimeout);
        let t = conn(
            6,
            ("10.50.0.20:5000", "1.1.1.1:443"),
            ("1.1.1.1:443", "203.0.113.7:5000"),
        );
        let [o, _] = records(&ifs(), &delta(&t, ctr(60, 1), z, End::Final));
        assert_eq!(o.unwrap().reason, EndReason::EndOfFlowDetected);
    }

    /// Captures datagrams; fails every send while `down` is set.
    #[derive(Clone, Default)]
    struct Wire {
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        down: Arc<Mutex<bool>>,
    }

    impl Transport for Wire {
        fn send(&mut self, msg: &[u8]) -> io::Result<()> {
            if *self.down.lock().unwrap() {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            self.sent.lock().unwrap().push(msg.to_vec());
            Ok(())
        }
    }

    impl Wire {
        fn take(&self, d: &mut Decoder) -> Vec<Message> {
            let sent = std::mem::take(&mut *self.sent.lock().unwrap());
            sent.iter().map(|m| d.decode(m)).collect()
        }
    }

    /// A clock the test moves by hand.
    fn clock() -> (impl FnMut() -> Instant + Send, Arc<AtomicU64>) {
        let base = Instant::now();
        let ms = Arc::new(AtomicU64::new(0));
        let m = ms.clone();
        (
            move || base + Duration::from_millis(m.load(Ordering::Relaxed)),
            ms,
        )
    }

    fn udp(c: &Conn, n: u64) -> Delta<'_> {
        delta(c, ctr(100 * n, n), Counter::default(), End::Interim)
    }

    fn counter(x: &impl Sink, name: &str) -> f64 {
        let mut out: Vec<Metric> = Vec::new();
        x.metrics(&mut out);
        out.iter().find(|m| m.name == name).unwrap().samples[0].1
    }

    #[test]
    fn template_on_start_and_every_30s() {
        let wire = Wire::default();
        let (clk, ms) = clock();
        let mut x = Exporter::new(wire.clone(), clk, 9, ifs());
        let mut d = Decoder::default();
        let c = conn(
            17,
            ("10.50.0.20:5000", "1.1.1.1:53"),
            ("1.1.1.1:53", "203.0.113.7:5000"),
        );
        let shape = |m: &[Message]| -> Vec<(usize, usize)> {
            m.iter().map(|m| (m.templates, m.records.len())).collect()
        };

        x.flush(T0);
        let m = wire.take(&mut d);
        assert_eq!(
            shape(&m),
            [(1, 0)],
            "a quiet start still sends the template"
        );
        assert_eq!(m[0].domain, 9);

        x.flush(T0);
        assert!(wire.take(&mut d).is_empty(), "nothing due, nothing sent");

        ms.store(29_999, Ordering::Relaxed);
        x.record(&udp(&c, 1));
        x.flush(T0);
        assert_eq!(shape(&wire.take(&mut d)), [(0, 1)]);

        ms.store(30_000, Ordering::Relaxed);
        x.record(&udp(&c, 1));
        x.flush(T0);
        assert_eq!(
            shape(&wire.take(&mut d)),
            [(1, 1)],
            "refresh leads the next message"
        );

        // A lost template stays due.
        ms.store(60_000, Ordering::Relaxed);
        *wire.down.lock().unwrap() = true;
        x.record(&udp(&c, 1));
        x.flush(T0);
        *wire.down.lock().unwrap() = false;
        ms.store(61_000, Ordering::Relaxed);
        x.record(&udp(&c, 1));
        x.flush(T0);
        let m = wire.take(&mut d);
        assert_eq!(shape(&m), [(1, 1)]);
        assert_eq!(m[0].seq, 3, "the dropped record is a sequence gap");

        assert_eq!(counter(&x, "fw_ipfix_templates_sent_total"), 3.0);
        assert_eq!(counter(&x, "fw_ipfix_records_total"), 3.0);
        assert_eq!(counter(&x, "fw_ipfix_send_errors_total"), 1.0);
        assert_eq!(TEMPLATE_REFRESH, Duration::from_secs(30));
    }

    #[test]
    fn full_message_is_sent_before_the_tick_ends() {
        let wire = Wire::default();
        let (clk, _) = clock();
        let mut x = Exporter::new(wire.clone(), clk, 0, ifs());
        let mut d = Decoder::default();
        let c = conn(
            17,
            ("10.50.0.20:5000", "1.1.1.1:53"),
            ("1.1.1.1:53", "203.0.113.7:5000"),
        );
        // 17 records fit beside the template, 18 without it.
        for n in 1..=17 {
            x.record(&udp(&c, n));
        }
        assert!(wire.sent.lock().unwrap().is_empty());
        for n in 18..=40 {
            x.record(&udp(&c, n));
        }
        let m = wire.take(&mut d);
        let shape: Vec<_> = m
            .iter()
            .map(|m| (m.templates, m.records.len(), m.seq))
            .collect();
        assert_eq!(shape, [(1, 17, 0), (0, 18, 17)]);
        x.flush(T0);
        let m = wire.take(&mut d);
        assert_eq!((m[0].templates, m[0].records.len(), m[0].seq), (0, 5, 35));
        let octets: Vec<u64> = m[0].records.iter().map(|r| r.octets).collect();
        assert_eq!(
            octets,
            [3600, 3700, 3800, 3900, 4000],
            "order kept across messages"
        );
        assert_eq!(counter(&x, "fw_ipfix_records_total"), 40.0);
    }

    #[test]
    fn loopback_datagram_decodes() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut x = Exporter::connect(rx.local_addr().unwrap(), 42, ifs()).unwrap();
        let c = conn(
            6,
            ("10.50.0.20:40000", "1.1.1.1:443"),
            ("1.1.1.1:443", "203.0.113.7:40000"),
        );
        x.record(&delta(&c, ctr(1200, 10), ctr(64_000, 50), End::Final));
        x.flush(T0);
        let mut buf = [0u8; 2048];
        let n = rx.recv(&mut buf).unwrap();
        let m = Decoder::default().decode(&buf[..n]);
        assert_eq!((m.domain, m.seq, m.templates), (42, 0, 1));
        let [o, r] = &m.records[..] else {
            panic!("{m:?}")
        };
        assert_eq!(
            show(o),
            "10.50.0.20:40000 > 1.1.1.1:443 nat 203.0.113.7:40000 > 1.1.1.1:443 if 2>1 vlan 0"
        );
        assert_eq!((o.octets, r.octets, r.packets), (1200, 64_000, 50));
        assert_eq!(r.reason, EndReason::EndOfFlowDetected);
        assert_eq!(counter(&x, "fw_ipfix_records_total"), 2.0);
    }
}
