use std::time::{Duration, Instant};

/// Runs `f` every `period` on a fixed schedule, so run time doesn't cause drift.
/// A run that overruns its slot starts the next one immediately, without
/// bursting to catch up.
pub fn every<F: FnMut()>(period: Duration, mut f: F) -> ! {
    let mut next = Instant::now();
    loop {
        f();
        next += period;
        let now = Instant::now();
        match next.checked_duration_since(now) {
            Some(wait) => std::thread::sleep(wait),
            None => next = now,
        }
    }
}
