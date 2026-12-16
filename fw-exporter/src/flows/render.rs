//! The flow metrics, built from the accounting state once per tick.

use super::aggregate::TagTotals;
use super::state::State;
use crate::ct::{Counter, ORIG, REPLY};
use crate::metrics::Metric;

const DIRS: [(usize, &str); 2] = [(ORIG, "orig"), (REPLY, "reply")];

impl State {
    pub fn metrics(&self) -> Vec<Metric> {
        let names = self.tags.names();
        // Tags with no traffic yet still get zero series, so rate() has a start.
        let unseen = TagTotals::new();
        let mut bytes = Metric::counter(
            "fw_flow_bytes_total",
            "Bytes through conntrack, by tag and direction",
        );
        let mut packets = Metric::counter(
            "fw_flow_packets_total",
            "Packets through conntrack, by tag and direction",
        );
        let mut closed = Metric::counter(
            "fw_flows_closed_total",
            "Flows ended by a destroy event, by tag",
        );
        let mut duration = Metric::histogram(
            "fw_flow_duration_seconds",
            "Lifetime of ended flows, by tag",
        );
        let mut active = Metric::gauge(
            "fw_flows_active",
            "Conntrack entries in the last dump, by tag",
        );
        let mut host_bytes = Metric::counter(
            "fw_host_bytes_total",
            "Bytes by internal host, tag and direction",
        );
        let mut host_packets = Metric::counter(
            "fw_host_packets_total",
            "Packets by internal host, tag and direction",
        );

        for (t, tag) in names.iter().enumerate() {
            let tag = tag.as_str();
            active.push(
                &[("tag", tag)],
                self.snap.active.get(t).copied().unwrap_or(0) as f64,
            );
            let tt = self.totals.tags.get(t).unwrap_or(&unseen);
            for (d, dir) in DIRS {
                bytes.push(&[("tag", tag), ("direction", dir)], tt.ctr[d].bytes as f64);
                packets.push(
                    &[("tag", tag), ("direction", dir)],
                    tt.ctr[d].packets as f64,
                );
            }
            closed.push(&[("tag", tag)], tt.closed as f64);
            duration.push_histogram(&[("tag", tag)], tt.duration.clone());
            for (h, ctr) in tt.hosts.iter().enumerate() {
                if *ctr == [Counter::default(); 2] {
                    continue;
                }
                let h = h as u16;
                let (host, net) = (self.hosts.name(h), self.hosts.net(h));
                for (d, dir) in DIRS {
                    let l = [
                        ("host", host),
                        ("net", net),
                        ("tag", tag),
                        ("direction", dir),
                    ];
                    host_bytes.push(&l, ctr[d].bytes as f64);
                    host_packets.push(&l, ctr[d].packets as f64);
                }
            }
        }

        let mut by_state = Metric::gauge(
            "fw_flows_active_by_state",
            "Conntrack entries in the last dump, by protocol and state",
        );
        for (proto, state, n) in self.snap.by_state() {
            by_state.push(&[("proto", proto), ("state", state)], n as f64);
        }

        let s = self.stats;
        let mut out = vec![bytes, packets, closed, duration];
        if self.totals.host_metrics() {
            out.extend([host_bytes, host_packets]);
        }
        out.extend([
            active,
            by_state,
            Metric::gauge("fw_flows_offloaded", "Conntrack entries in a flowtable in the last dump")
                .with(&[], self.snap.offloaded as f64),
            Metric::counter(
                "fw_flow_events_lost_total",
                "Destroy event queue overflows; each loses the final bytes of an unknown number of flows",
            )
            .with(&[], s.events_lost as f64),
            Metric::counter(
                "fw_flows_vanished_total",
                "Flows missing from two dumps in a row without a destroy event",
            )
            .with(&[], s.vanished as f64),
            Metric::counter("fw_flow_ipv6_skipped_total", "IPv6 conntrack entries ignored")
                .with(&[], s.ipv6_skipped as f64),
            Metric::counter(
                "fw_flow_decode_errors_total",
                "Conntrack messages that failed to decode",
            )
            .with(&[], s.decode_errors as f64),
        ]);
        if let Some(sink) = &self.sink {
            sink.metrics(&mut out);
        }
        out
    }
}
