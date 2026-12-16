use std::time::{SystemTime, UNIX_EPOCH};

/// Wall-clock seconds since the Unix epoch; 0 if the clock is before 1970.
pub fn now_unix() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}
