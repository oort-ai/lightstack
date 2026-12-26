use std::time::{Duration, Instant};

/// How long to measure, and with how many connections. As a test, a benchmark only
/// shows that it works.
pub fn period() -> (Duration, [usize; 2]) {
    if std::env::args().any(|arg| arg == "--bench") {
        (Duration::from_millis(1000), [100, 8000])
    } else {
        (Duration::from_millis(5), [10, 100])
    }
}

/// Repeats something for a while, and returns how often per second it happened.
pub fn rate(time: Duration, mut f: impl FnMut() -> u64) -> f64 {
    // The first times are for caches and windows to grow.
    let mut start = Instant::now();
    while start.elapsed() < time / 4 {
        f();
    }
    start = Instant::now();
    let mut count = 0;
    while start.elapsed() < time {
        count += f();
    }
    count as f64 / start.elapsed().as_secs_f64()
}
