//! Metric families and the Prometheus text exposition format (0.0.4).

use std::fmt::Write;

pub type Labels = Vec<(&'static str, String)>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetricKind {
    Gauge,
    Counter,
    Histogram,
}

impl MetricKind {
    fn as_str(self) -> &'static str {
        match self {
            MetricKind::Gauge => "gauge",
            MetricKind::Counter => "counter",
            MetricKind::Histogram => "histogram",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Metric {
    pub name: &'static str,
    pub help: &'static str,
    pub kind: MetricKind,
    pub samples: Vec<(Labels, f64)>,
    /// Only for `MetricKind::Histogram`, rendered as `_bucket`, `_sum` and `_count`.
    pub histograms: Vec<(Labels, Histogram)>,
}

/// Observations by upper bound. `buckets[i]` counts values in
/// `(bounds[i-1], bounds[i]]`; rendering makes them cumulative and adds `+Inf`.
#[derive(Clone, Debug, PartialEq)]
pub struct Histogram {
    pub bounds: &'static [f64],
    pub buckets: Vec<u64>,
    pub sum: f64,
    pub count: u64,
}

impl Histogram {
    /// `bounds` must be ascending and finite.
    pub fn new(bounds: &'static [f64]) -> Self {
        Histogram {
            bounds,
            buckets: vec![0; bounds.len()],
            sum: 0.0,
            count: 0,
        }
    }

    pub fn observe(&mut self, v: f64) {
        if let Some(i) = self.bounds.iter().position(|&b| v <= b) {
            self.buckets[i] += 1;
        }
        self.sum += v;
        self.count += 1;
    }
}

impl Metric {
    pub fn new(name: &'static str, help: &'static str, kind: MetricKind) -> Self {
        Metric {
            name,
            help,
            kind,
            samples: Vec::new(),
            histograms: Vec::new(),
        }
    }

    pub fn histogram(name: &'static str, help: &'static str) -> Self {
        Self::new(name, help, MetricKind::Histogram)
    }

    pub fn push_histogram(&mut self, labels: &[(&'static str, &str)], h: Histogram) {
        let labels = labels.iter().map(|&(k, v)| (k, v.to_owned())).collect();
        self.histograms.push((labels, h));
    }

    pub fn gauge(name: &'static str, help: &'static str) -> Self {
        Self::new(name, help, MetricKind::Gauge)
    }

    pub fn counter(name: &'static str, help: &'static str) -> Self {
        Self::new(name, help, MetricKind::Counter)
    }

    pub fn with(mut self, labels: &[(&'static str, &str)], value: f64) -> Self {
        self.push(labels, value);
        self
    }

    pub fn push(&mut self, labels: &[(&'static str, &str)], value: f64) {
        let labels = labels.iter().map(|&(k, v)| (k, v.to_owned())).collect();
        self.samples.push((labels, value));
    }
}

/// Collects samples for many metric families, in first-seen order so output
/// is stable. Collectors have a handful of families, so lookup is linear.
#[derive(Default)]
pub struct Families(Vec<Metric>);

impl Families {
    pub fn add(
        &mut self,
        name: &'static str,
        help: &'static str,
        kind: MetricKind,
        labels: &[(&'static str, &str)],
        v: f64,
    ) {
        let i = match self.0.iter().position(|m| m.name == name) {
            Some(i) => i,
            None => {
                self.0.push(Metric::new(name, help, kind));
                self.0.len() - 1
            }
        };
        self.0[i].push(labels, v);
    }

    pub fn into_vec(self) -> Vec<Metric> {
        self.0
    }
}

pub fn render(metrics: &[Metric]) -> String {
    let mut out = String::with_capacity(size_hint(metrics));
    render_into(&mut out, metrics);
    out
}

/// Estimated byte length of `render(metrics)`, for pre-sizing buffers.
pub fn size_hint(metrics: &[Metric]) -> usize {
    metrics
        .iter()
        .map(|m| {
            let header = 2 * m.name.len() + m.help.len() + 24;
            let samples: usize = m
                .samples
                .iter()
                .map(|(labels, _)| {
                    let l: usize = labels.iter().map(|(k, v)| k.len() + v.len() + 4).sum();
                    m.name.len() + l + 26
                })
                .sum();
            let hists: usize = m
                .histograms
                .iter()
                .map(|(labels, h)| {
                    let l: usize = labels.iter().map(|(k, v)| k.len() + v.len() + 4).sum();
                    (h.bounds.len() + 3) * (m.name.len() + l + 40)
                })
                .sum();
            header + samples + hists
        })
        .sum()
}

pub fn render_into(out: &mut String, metrics: &[Metric]) {
    for m in metrics {
        out.push_str("# HELP ");
        out.push_str(m.name);
        out.push(' ');
        escape_into(out, m.help, false);
        out.push_str("\n# TYPE ");
        out.push_str(m.name);
        out.push(' ');
        out.push_str(m.kind.as_str());
        out.push('\n');
        for (labels, value) in &m.samples {
            sample(out, m.name, "", labels, None, *value);
        }
        for (labels, h) in &m.histograms {
            let mut cum = 0;
            for (&le, &n) in h.bounds.iter().zip(&h.buckets) {
                cum += n;
                sample(out, m.name, "_bucket", labels, Some(le), cum as f64);
            }
            sample(
                out,
                m.name,
                "_bucket",
                labels,
                Some(f64::INFINITY),
                h.count as f64,
            );
            sample(out, m.name, "_sum", labels, None, h.sum);
            sample(out, m.name, "_count", labels, None, h.count as f64);
        }
    }
}

fn sample(out: &mut String, name: &str, suffix: &str, labels: &Labels, le: Option<f64>, v: f64) {
    out.push_str(name);
    out.push_str(suffix);
    if !labels.is_empty() || le.is_some() {
        out.push('{');
        for (i, (k, v)) in labels.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(k);
            out.push_str("=\"");
            escape_into(out, v, true);
            out.push('"');
        }
        if let Some(le) = le {
            if !labels.is_empty() {
                out.push(',');
            }
            out.push_str("le=\"");
            write_value(out, le);
            out.push('"');
        }
        out.push('}');
    }
    out.push(' ');
    write_value(out, v);
    out.push('\n');
}

// fmt::Write for String is infallible, so write! results are ignored.
fn write_value(out: &mut String, v: f64) {
    if v.is_nan() {
        out.push_str("NaN");
    } else if v.is_infinite() {
        out.push_str(if v > 0.0 { "+Inf" } else { "-Inf" });
    } else if v.fract() == 0.0 && v.abs() < 1e15 {
        let _ = write!(out, "{}", v as i64);
    } else {
        let _ = write!(out, "{v}");
    }
}

/// HELP text escapes `\` and newline; label values also escape `"`.
fn escape_into(out: &mut String, s: &str, quote: bool) {
    let mut start = 0;
    for (i, b) in s.bytes().enumerate() {
        let esc = match b {
            b'\\' => r"\\",
            b'\n' => r"\n",
            b'"' if quote => r#"\""#,
            _ => continue,
        };
        out.push_str(&s[start..i]);
        out.push_str(esc);
        start = i + 1;
    }
    out.push_str(&s[start..]);
}

/// Lowercase and replace anything outside [a-z0-9_] with '_', collapsing runs.
pub fn sanitize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut last_us = true;
    for c in s.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            out.push(c);
            last_us = false;
        } else if !last_us {
            out.push('_');
            last_us = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}
