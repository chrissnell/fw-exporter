use fw_exporter::metrics::render;
use fw_exporter::ping::icmp::{checksum, echo_reply_seq, echo_request, strip_ipv4};
use fw_exporter::ping::route::{default_v4, default_v6};
use fw_exporter::ping::{Kind, Report, Resolved, Stats, Target, bounds, quantile};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn targets() {
    let t: Target = "gateway".parse().unwrap();
    assert_eq!((t.label.as_str(), t.kind), ("gateway", Kind::Gateway4));
    assert_eq!("gateway6".parse::<Target>().unwrap().kind, Kind::Gateway6);
    assert_eq!(
        "1.1.1.1".parse::<Target>().unwrap().kind,
        Kind::Addr {
            addr: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            scope: None
        }
    );
    assert_eq!(
        "fe80::1%wan".parse::<Target>().unwrap().kind,
        Kind::Addr {
            addr: "fe80::1".parse().unwrap(),
            scope: Some("wan".into())
        }
    );
    assert!("fe80::1%".parse::<Target>().is_err());
    assert!("1.1.1.1%wan".parse::<Target>().is_err());
    assert!("gw".parse::<Target>().is_err());
}

// From a little-endian host, as the kernel prints it there.
const ROUTE: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wan\t00000000\t0100A8C0\t0003\t0\t0\t200\t00000000\t0\t0\t0
lte\t00000000\t01FEA8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
blk\t00000000\t01FFA8C0\t0203\t0\t0\t1\t00000000\t0\t0\t0
lan\t0032320A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";

#[test]
fn ipv4_default_gateway() {
    // Lowest metric wins; the reject route doesn't count.
    assert_eq!(
        default_v4(ROUTE),
        Some((Ipv4Addr::new(192, 168, 254, 1), "lte".into()))
    );
    // A point-to-point default has no gateway.
    let ppp = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
               ppp0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\n";
    assert_eq!(default_v4(ppp), None);
    assert_eq!(default_v4(""), None);
}

#[test]
fn ipv6_default_gateway() {
    let t = "\
20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     lan
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000002 00000000 00450003      wan
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo
";
    assert_eq!(
        default_v6(t),
        Some(("fe80::1".parse::<Ipv6Addr>().unwrap(), "wan".into()))
    );
    assert_eq!(default_v6(t.lines().last().unwrap()), None);
}

#[test]
fn icmp_round_trip() {
    let token = 0x0123_4567_89ab_cdef;
    let req = echo_request(false, 0x1234, 7, token);
    assert_eq!(&req[..8], &[8, 0, req[2], req[3], 0x12, 0x34, 0, 7]);
    assert_eq!(checksum(&req), 0, "a valid checksum sums to zero");

    // The echo reply: type 0, same body (checksum not checked).
    let mut reply = req;
    reply[0] = 0;
    assert_eq!(echo_reply_seq(&reply, false, token), Some(7));
    assert_eq!(echo_reply_seq(&reply, false, token + 1), None);
    assert_eq!(echo_reply_seq(&req, false, token), None, "a request");
    assert_eq!(echo_reply_seq(&reply[..15], false, token), None);

    let mut ip = vec![0x45; 20];
    ip.extend_from_slice(&reply);
    assert_eq!(strip_ipv4(&ip), Some(&reply[..]));
    assert_eq!(strip_ipv4(&[0x44]), None);
    assert_eq!(strip_ipv4(&[0x65, 0, 0]), None);

    let mut r6 = echo_request(true, 0, 9, token);
    assert_eq!((r6[0], r6[2], r6[3]), (128, 0, 0));
    r6[0] = 129;
    assert_eq!(echo_reply_seq(&r6, true, token), Some(9));
    assert_eq!(echo_reply_seq(&r6, false, token), None);
}

#[test]
fn checksum_rfc1071_example() {
    // RFC 1071 section 3: the sum of these words is ddf2.
    assert_eq!(checksum(&[0, 1, 0xf2, 3, 0xf4, 0xf5, 0xf6, 0xf7]), !0xddf2);
    assert_eq!(checksum(&[0xff]), !0xff00);
}

#[test]
fn histogram_bounds() {
    let b = bounds(1.0);
    assert_eq!(&b[..5], &[0.0001, 0.000119, 0.000141, 0.000168, 0.0002]);
    assert_eq!(b[4 * 10], 0.102);
    assert!(b[b.len() - 2] < 1.0 && *b.last().unwrap() >= 1.0);
    assert!(b.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn quantiles() {
    let v = [1.0, 2.0, 3.0, 4.0, 5.0];
    assert_eq!(quantile(&v, 0.0), 1.0);
    assert_eq!(quantile(&v, 0.5), 3.0);
    assert_eq!(quantile(&v, 0.9), 4.6);
    assert_eq!(quantile(&v, 1.0), 5.0);
    assert_eq!(quantile(&[7.0], 0.25), 7.0);
}

#[test]
fn report() {
    let mut s = Stats::new(&[0.001, 0.01]);
    for rtt in [0.004, 0.002, 0.008] {
        s.sent();
        s.reply(rtt);
    }
    s.sent();
    s.lost();
    let dest = Resolved {
        addr: "192.168.0.1".parse().unwrap(),
        scope_id: 0,
        iface: "wan".into(),
    };
    let mut r = Report::default();
    r.add("gateway", Some(&dest), &mut s);
    let out = render(&r.finish());
    for line in [
        r#"fw_ping_rtt_seconds_bucket{target="gateway",le="0.001"} 0"#,
        r#"fw_ping_rtt_seconds_bucket{target="gateway",le="0.01"} 3"#,
        r#"fw_ping_rtt_seconds_count{target="gateway"} 3"#,
        r#"fw_ping_sent_total{target="gateway"} 4"#,
        r#"fw_ping_lost_total{target="gateway"} 1"#,
        r#"fw_ping_window_rtt_seconds{target="gateway",quantile="0"} 0.002"#,
        r#"fw_ping_window_rtt_seconds{target="gateway",quantile="0.5"} 0.004"#,
        r#"fw_ping_window_rtt_seconds{target="gateway",quantile="1"} 0.008"#,
        r#"fw_ping_window_loss_ratio{target="gateway"} 0.25"#,
        r#"fw_ping_target_info{target="gateway",address="192.168.0.1",interface="wan"} 1"#,
    ] {
        assert!(
            out.contains(&format!("{line}\n")),
            "missing {line} in\n{out}"
        );
    }

    // The next window starts empty: no quantiles or loss, counters kept.
    let mut r = Report::default();
    r.add("gateway", None, &mut s);
    let out = render(&r.finish());
    assert!(out.contains("fw_ping_sent_total{target=\"gateway\"} 4\n"));
    assert!(!out.contains("fw_ping_window_rtt_seconds{"));
    assert!(!out.contains("fw_ping_window_loss_ratio{"));
    assert!(!out.contains("fw_ping_target_info{"));

    // A window of only losses reports 100% loss and no RTTs.
    s.sent();
    s.lost();
    let mut r = Report::default();
    r.add("gateway", None, &mut s);
    let out = render(&r.finish());
    assert!(out.contains("fw_ping_window_loss_ratio{target=\"gateway\"} 1\n"));
    assert!(!out.contains("fw_ping_window_rtt_seconds{"));
}
