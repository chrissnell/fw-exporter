//! ICMP echo latency and loss per target, for smokeping-style graphs.
//!
//! Each target is pinged every `--ping-interval`. Replies feed a cumulative
//! RTT histogram (for heatmaps) and a per-`--interval` window whose quantiles
//! are exported as gauges (for median line + min/max smoke bands). A request
//! unanswered within `--ping-timeout`, or that couldn't be sent (no route,
//! no default gateway), counts as lost, so an outage shows as loss rather
//! than missing data.

pub mod icmp;
pub mod route;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::ctor;

use crate::metrics::{Histogram, Metric};
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Next hop of the main table's IPv4 default route, re-read every ping.
    Gateway4,
    /// Next hop of the main table's IPv6 default route, re-read every ping.
    Gateway6,
    /// A fixed address; `scope` is the interface for an IPv6 link-local one.
    Addr { addr: IpAddr, scope: Option<String> },
}

/// A `--ping` argument. `label` is the argument as given, used as the
/// `target` label so series survive a gateway change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub label: String,
    pub kind: Kind,
}

impl FromStr for Target {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let kind = match s {
            "gateway" => Kind::Gateway4,
            "gateway6" => Kind::Gateway6,
            _ => {
                let (a, scope) = match s.split_once('%') {
                    Some((a, i)) if !i.is_empty() => (a, Some(i.to_owned())),
                    Some(_) => return Err(format!("{s:?}: empty interface after %")),
                    None => (s, None),
                };
                let addr: IpAddr = a
                    .parse()
                    .map_err(|_| format!("{s:?}: not an IP address, gateway or gateway6"))?;
                if scope.is_some() && addr.is_ipv4() {
                    return Err(format!("{s:?}: %interface is only for IPv6"));
                }
                Kind::Addr { addr, scope }
            }
        };
        Ok(Target {
            label: s.to_owned(),
            kind,
        })
    }
}

/// Where a target's pings currently go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub addr: IpAddr,
    /// `sin6_scope_id`; 0 unless link-local.
    pub scope_id: u32,
    /// Outgoing interface when known (from the route or `%iface`), else "".
    pub iface: String,
}

/// Lowest histogram bound; anything faster lands in the first bucket.
const MIN_BOUND: f64 = 0.0001;

/// Histogram bounds from 100µs up to the first one at or past `max`, four
/// per doubling (about 19% apart), rounded to three significant figures so
/// `le` labels read cleanly. Leaked: built once per process.
pub fn bounds(max: f64) -> &'static [f64] {
    let mut v = Vec::new();
    for k in 0.. {
        let b = MIN_BOUND * 2f64.powf(f64::from(k) / 4.0);
        let b: f64 = format!("{b:.2e}").parse().expect("formatted float parses");
        v.push(b);
        if b >= max {
            break;
        }
    }
    Box::leak(v.into_boxed_slice())
}

/// Counters for one target plus the current window's samples.
#[derive(Clone, Debug)]
pub struct Stats {
    pub sent: u64,
    pub lost: u64,
    pub rtt: Histogram,
    window: Vec<f64>,
    window_lost: u64,
}

impl Stats {
    pub fn new(bounds: &'static [f64]) -> Self {
        Stats {
            sent: 0,
            lost: 0,
            rtt: Histogram::new(bounds),
            window: Vec::new(),
            window_lost: 0,
        }
    }

    pub fn sent(&mut self) {
        self.sent += 1;
    }

    pub fn reply(&mut self, rtt: f64) {
        self.rtt.observe(rtt);
        self.window.push(rtt);
    }

    pub fn lost(&mut self) {
        self.lost += 1;
        self.window_lost += 1;
    }
}

/// Window quantiles exported, with their label values. 0 and 1 are min and max.
const QUANTILES: [(f64, &str); 7] = [
    (0.0, "0"),
    (0.1, "0.1"),
    (0.25, "0.25"),
    (0.5, "0.5"),
    (0.75, "0.75"),
    (0.9, "0.9"),
    (1.0, "1"),
];

/// Linear interpolation between closest ranks; `sorted` must be non-empty.
pub fn quantile(sorted: &[f64], q: f64) -> f64 {
    let pos = q * (sorted.len() - 1) as f64;
    let (lo, hi) = (pos.floor() as usize, pos.ceil() as usize);
    sorted[lo] + (sorted[hi] - sorted[lo]) * (pos - lo as f64)
}

/// Builds the ping metric families across targets.
pub struct Report {
    rtt: Metric,
    sent: Metric,
    lost: Metric,
    window_rtt: Metric,
    window_loss: Metric,
    info: Metric,
}

impl Default for Report {
    fn default() -> Self {
        Report {
            rtt: Metric::histogram(
                "fw_ping_rtt_seconds",
                "Round-trip time of ICMP echo replies; _count is replies received",
            ),
            sent: Metric::counter("fw_ping_sent_total", "ICMP echo requests attempted"),
            lost: Metric::counter(
                "fw_ping_lost_total",
                "Echo requests unanswered within --ping-timeout or that could not be sent",
            ),
            window_rtt: Metric::gauge(
                "fw_ping_window_rtt_seconds",
                "RTT quantiles of the replies received during the last --interval",
            ),
            window_loss: Metric::gauge(
                "fw_ping_window_loss_ratio",
                "Fraction of echo requests lost during the last --interval",
            ),
            info: Metric::gauge(
                "fw_ping_target_info",
                "Address and interface each target currently resolves to",
            ),
        }
    }
}

impl Report {
    /// Adds one target and starts its next window.
    pub fn add(&mut self, label: &str, dest: Option<&Resolved>, s: &mut Stats) {
        let t = [("target", label)];
        self.rtt.push_histogram(&t, s.rtt.clone());
        self.sent.push(&t, s.sent as f64);
        self.lost.push(&t, s.lost as f64);

        let mut w = std::mem::take(&mut s.window);
        let lost = std::mem::take(&mut s.window_lost);
        if !w.is_empty() {
            w.sort_by(f64::total_cmp);
            for (q, ql) in QUANTILES {
                self.window_rtt
                    .push(&[("target", label), ("quantile", ql)], quantile(&w, q));
            }
        }
        let n = w.len() as u64 + lost;
        if n > 0 {
            self.window_loss.push(&t, lost as f64 / n as f64);
        }
        // Reuse the allocation for the next window.
        w.clear();
        s.window = w;

        if let Some(d) = dest {
            let addr = d.addr.to_string();
            self.info.push(
                &[
                    ("target", label),
                    ("address", &addr),
                    ("interface", &d.iface),
                ],
                1.0,
            );
        }
    }

    pub fn finish(self) -> Vec<Metric> {
        vec![
            self.rtt,
            self.sent,
            self.lost,
            self.window_rtt,
            self.window_loss,
            self.info,
        ]
    }
}
