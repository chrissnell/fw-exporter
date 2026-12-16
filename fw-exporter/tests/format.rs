use fw_exporter::metrics::{Families, Histogram, Metric, MetricKind, render, sanitize, size_hint};

#[test]
fn renders_gauge_with_labels() {
    let metrics = vec![Metric {
        name: "fw_flows_active",
        help: "Tracked flows, by tag",
        kind: MetricKind::Gauge,
        samples: vec![
            (vec![("tag", "lan_inet".to_string())], 42.0),
            (vec![("tag", "iot_inet".to_string())], 357.0),
        ],
        histograms: Vec::new(),
    }];
    let out = render(&metrics);
    assert_eq!(
        out,
        "# HELP fw_flows_active Tracked flows, by tag\n\
         # TYPE fw_flows_active gauge\n\
         fw_flows_active{tag=\"lan_inet\"} 42\n\
         fw_flows_active{tag=\"iot_inet\"} 357\n"
    );
}

#[test]
fn renders_counter_without_labels() {
    let m = Metric::counter(
        "fw_flows_vanished_total",
        "Flows gone without a destroy event",
    )
    .with(&[], 7.0);
    let out = render(&[m]);
    assert!(out.contains("# TYPE fw_flows_vanished_total counter\n"));
    assert!(out.ends_with("\nfw_flows_vanished_total 7\n"));
}

#[test]
fn renders_multiple_labels_in_order() {
    let m = Metric::counter("fw_flow_bytes_total", "Bytes")
        .with(&[("tag", "lan_inet"), ("direction", "orig")], 1.0);
    assert!(render(&[m]).contains(r#"fw_flow_bytes_total{tag="lan_inet",direction="orig"} 1"#));
}

#[test]
fn escapes_label_values() {
    let m = Metric::gauge("g", "h").with(&[("v", "a\\b\"c\nd")], 1.0);
    assert!(render(&[m]).contains(r#"g{v="a\\b\"c\nd"} 1"#));
}

#[test]
fn escapes_help_without_quotes() {
    let m = Metric::gauge("g", "back\\slash \"quoted\"\nnext");
    assert!(render(&[m]).starts_with("# HELP g back\\\\slash \"quoted\"\\nnext\n"));
}

#[test]
fn passes_multibyte_label_values_through() {
    let m = Metric::gauge("g", "h").with(&[("host", "café\"")], 1.0);
    assert!(render(&[m]).contains(r#"g{host="café\""} 1"#));
}

#[test]
fn formats_values() {
    let m = Metric::gauge("g", "h")
        .with(&[("v", "int")], 1_765_000_000.0)
        .with(&[("v", "frac")], 0.25)
        .with(&[("v", "neg")], -3.0)
        .with(&[("v", "big")], 1e20)
        .with(&[("v", "nan")], f64::NAN)
        .with(&[("v", "inf")], f64::INFINITY)
        .with(&[("v", "ninf")], f64::NEG_INFINITY);
    let out = render(&[m]);
    for line in [
        r#"g{v="int"} 1765000000"#,
        r#"g{v="frac"} 0.25"#,
        r#"g{v="neg"} -3"#,
        r#"g{v="big"} 100000000000000000000"#,
        r#"g{v="nan"} NaN"#,
        r#"g{v="inf"} +Inf"#,
        r#"g{v="ninf"} -Inf"#,
    ] {
        assert!(
            out.contains(&format!("{line}\n")),
            "missing {line:?} in\n{out}"
        );
    }
}

#[test]
fn size_hint_covers_typical_output() {
    let mut m = Metric::counter("fw_host_bytes_total", "Bytes by host");
    for i in 0..100 {
        let host = format!("host{i}");
        m.push(
            &[("host", &host), ("tag", "lan_inet"), ("direction", "reply")],
            123_456_789.0,
        );
    }
    let metrics = [m];
    assert!(size_hint(&metrics) >= render(&metrics).len());
}

#[test]
fn families_group_by_name_in_first_seen_order() {
    let mut f = Families::default();
    f.add("b_total", "B", MetricKind::Counter, &[("x", "1")], 1.0);
    f.add("a", "A", MetricKind::Gauge, &[], 2.0);
    f.add("b_total", "B", MetricKind::Counter, &[("x", "2")], 3.0);
    let v = f.into_vec();
    assert_eq!(
        v.iter().map(|m| m.name).collect::<Vec<_>>(),
        ["b_total", "a"]
    );
    assert_eq!(v[0].samples.len(), 2);
    assert_eq!(v[1].kind, MetricKind::Gauge);
}

#[test]
fn sanitizes_names() {
    assert_eq!(sanitize("max states per rule"), "max_states_per_rule");
    assert_eq!(sanitize("rx 1024-maxB"), "rx_1024_maxb");
    assert_eq!(sanitize("__x__"), "x");
}

const BOUNDS: &[f64] = &[1.0, 5.0, 30.0];

#[test]
fn renders_histogram() {
    let mut h = Histogram::new(BOUNDS);
    for v in [0.5, 1.0, 4.0, 29.5, 100.0] {
        h.observe(v);
    }
    let mut m = Metric::histogram("fw_flow_duration_seconds", "Flow duration");
    m.push_histogram(&[("tag", "lan_inet")], h);
    let out = render(&[m]);
    assert_eq!(
        out,
        "# HELP fw_flow_duration_seconds Flow duration\n\
         # TYPE fw_flow_duration_seconds histogram\n\
         fw_flow_duration_seconds_bucket{tag=\"lan_inet\",le=\"1\"} 2\n\
         fw_flow_duration_seconds_bucket{tag=\"lan_inet\",le=\"5\"} 3\n\
         fw_flow_duration_seconds_bucket{tag=\"lan_inet\",le=\"30\"} 4\n\
         fw_flow_duration_seconds_bucket{tag=\"lan_inet\",le=\"+Inf\"} 5\n\
         fw_flow_duration_seconds_sum{tag=\"lan_inet\"} 135\n\
         fw_flow_duration_seconds_count{tag=\"lan_inet\"} 5\n"
    );
    assert!(size_hint(&[Metric::histogram("x", "y")]) > 0);
}

#[test]
fn renders_histogram_without_labels() {
    let mut m = Metric::histogram("h", "H");
    m.push_histogram(&[], Histogram::new(&[0.25]));
    let out = render(&[m]);
    assert!(out.contains("h_bucket{le=\"0.25\"} 0\nh_bucket{le=\"+Inf\"} 0\nh_sum 0\nh_count 0\n"));
}

#[test]
fn histogram_size_hint_covers_output() {
    let mut h = Histogram::new(BOUNDS);
    h.observe(123456.789);
    let mut m = Metric::histogram("fw_flow_duration_seconds", "Flow duration");
    m.push_histogram(&[("tag", "unknown_0xff")], h);
    let v = [m];
    assert!(size_hint(&v) >= render(&v).len());
}
