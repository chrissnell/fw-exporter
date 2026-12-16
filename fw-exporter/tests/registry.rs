use fw_exporter::metrics::Metric;
use fw_exporter::registry::Registry;
use std::time::Instant;

fn sample(v: f64) -> Vec<Metric> {
    vec![Metric::gauge("fw_flows_offloaded", "Offloaded flows").with(&[], v)]
}

#[test]
fn empty_registry_is_up() {
    let r = Registry::default();
    assert!(r.healthy());
    assert!(
        r.render()
            .ends_with("# TYPE fw_exporter_up gauge\nfw_exporter_up 1\n")
    );
}

#[test]
fn reports_collector_metrics_and_self_metrics() {
    let r = Registry::default();
    r.set("flows", Ok(sample(3.0)), Instant::now());
    let out = r.render();
    assert!(out.starts_with("# HELP fw_flows_offloaded Offloaded flows\n"));
    assert!(out.contains("\nfw_flows_offloaded 3\n"));
    assert!(out.contains("\nfw_exporter_collector_up{collector=\"flows\"} 1\n"));
    assert!(out.contains("fw_exporter_collector_duration_seconds{collector=\"flows\"} "));
    assert!(
        out.contains("fw_exporter_collector_last_success_timestamp_seconds{collector=\"flows\"} ")
    );
    assert!(out.contains("\nfw_exporter_up 1\n"));
}

#[test]
fn failure_drops_metrics_and_keeps_last_success() {
    let r = Registry::default();
    r.set("flows", Ok(sample(3.0)), Instant::now());
    let before = last_success(&r.render());
    assert!(before > 0.0);

    r.set("flows", Err("ctnetlink: EPERM".into()), Instant::now());
    let out = r.render();
    assert!(!out.contains("fw_flows_offloaded"));
    assert!(out.contains("fw_exporter_collector_up{collector=\"flows\"} 0\n"));
    assert!(out.contains("\nfw_exporter_up 0\n"));
    assert_eq!(last_success(&out), before);
    assert!(!r.healthy());

    r.set("flows", Ok(sample(4.0)), Instant::now());
    assert!(r.render().contains("\nfw_flows_offloaded 4\n"));
    assert!(r.healthy());
}

#[test]
fn one_failure_leaves_others_alone() {
    let r = Registry::default();
    r.set("drops", Err("bpf: EPERM".into()), Instant::now());
    r.set("flows", Ok(sample(1.0)), Instant::now());
    let out = r.render();
    assert!(out.contains("\nfw_flows_offloaded 1\n"));
    assert!(out.contains("fw_exporter_collector_up{collector=\"drops\"} 0\n"));
    assert!(out.contains("fw_exporter_collector_up{collector=\"flows\"} 1\n"));
}

fn last_success(out: &str) -> f64 {
    let prefix = "fw_exporter_collector_last_success_timestamp_seconds{collector=\"flows\"} ";
    out.lines()
        .find_map(|l| l.strip_prefix(prefix))
        .expect("last_success sample")
        .parse()
        .unwrap()
}
