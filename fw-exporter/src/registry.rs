//! Latest output of each collector, shared between collector threads and the
//! HTTP handler. A failed collector drops its metrics (no stale values) and
//! reports up=0 without affecting the others.

use crate::clock::now_unix;
use crate::metrics::{Metric, render_into, size_hint};
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

#[derive(Default)]
struct Section {
    metrics: Vec<Metric>,
    ok: bool,
    duration: f64,
    last_success: f64,
    last_error: Option<String>,
}

#[derive(Default)]
pub struct Registry {
    sections: Mutex<BTreeMap<&'static str, Section>>,
}

impl Registry {
    /// Publishes one collector run. `name` becomes the `collector` label;
    /// `started` is when the run began, for the duration gauge.
    pub fn set(&self, name: &'static str, result: Result<Vec<Metric>, String>, started: Instant) {
        let duration = started.elapsed().as_secs_f64();
        let mut g = self.lock();
        let s = g.entry(name).or_default();
        s.duration = duration;
        match result {
            Ok(metrics) => {
                if s.last_error.take().is_some() {
                    eprintln!("collector {name}: recovered");
                }
                s.metrics = metrics;
                s.ok = true;
                s.last_success = now_unix();
            }
            Err(e) => {
                // Log only on change to keep the journal quiet during long outages.
                if s.last_error.as_deref() != Some(e.as_str()) {
                    eprintln!("collector {name}: {e}");
                }
                s.metrics = Vec::new();
                s.ok = false;
                s.last_error = Some(e);
            }
        }
    }

    /// True when every collector's last run succeeded.
    pub fn healthy(&self) -> bool {
        self.lock().values().all(|s| s.ok)
    }

    pub fn render(&self) -> String {
        let g = self.lock();
        let mut up = Metric::gauge(
            "fw_exporter_collector_up",
            "1 if the collector's last run succeeded",
        );
        let mut dur = Metric::gauge(
            "fw_exporter_collector_duration_seconds",
            "Wall time of the collector's last run",
        );
        let mut last = Metric::gauge(
            "fw_exporter_collector_last_success_timestamp_seconds",
            "Unix time of the collector's last successful run",
        );
        let mut all_ok = true;
        for (name, s) in g.iter() {
            let l = [("collector", *name)];
            up.push(&l, f64::from(u8::from(s.ok)));
            dur.push(&l, s.duration);
            last.push(&l, s.last_success);
            all_ok &= s.ok;
        }
        let own = [
            up,
            dur,
            last,
            Metric::gauge(
                "fw_exporter_up",
                "1 if all collectors' last runs succeeded, 0 otherwise",
            )
            .with(&[], f64::from(u8::from(all_ok))),
        ];

        let cap = g.values().map(|s| size_hint(&s.metrics)).sum::<usize>() + size_hint(&own);
        let mut out = String::with_capacity(cap);
        for s in g.values() {
            render_into(&mut out, &s.metrics);
        }
        render_into(&mut out, &own);
        out
    }

    // A panicked writer can't leave a Section half-updated in a way that
    // matters for rendering, so a poisoned lock is still usable.
    fn lock(&self) -> MutexGuard<'_, BTreeMap<&'static str, Section>> {
        self.sections.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
