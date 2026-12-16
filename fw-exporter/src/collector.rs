use crate::opts::Opts;
use crate::registry::Registry;
use crate::sched::every;
use std::time::Duration;

/// A source of metrics, owned by one thread. Acquire kernel resources (sockets,
/// BPF programs) lazily in `tick`/`run` and report failures through the
/// `Registry`, so one broken source doesn't take down the exporter.
pub trait Collector: Send {
    /// Thread name; also the usual `collector` label passed to `Registry::set`.
    fn name(&self) -> &'static str;

    /// One collection cycle, publishing to `reg`. Also what `--once` runs.
    fn tick(&mut self, reg: &Registry);

    /// The thread body. Override for event-driven collectors with their own loop.
    fn run(mut self: Box<Self>, reg: &Registry, period: Duration) -> ! {
        every(period, || self.tick(reg))
    }
}

/// Builds a collector from the options: `Ok(None)` when the options disable
/// it, `Err` for configuration errors, which are fatal at startup.
pub type Ctor = fn(&Opts) -> Result<Option<Box<dyn Collector>>, String>;
