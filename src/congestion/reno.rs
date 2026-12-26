use std::time::Instant;

use super::hystart::HyStart;
use super::{Ack, Controller, ControllerConfig};

pub(super) struct Reno {
    slow_start: HyStart,
    config: ControllerConfig,
    window: u64,
    threshold: u64,
    credit: u64,
    recovery: bool,
}

impl Reno {
    pub fn new(config: ControllerConfig) -> Self {
        Reno {
            slow_start: HyStart::default(),
            window: config.initial_window(),
            threshold: config.max_window,
            config,
            credit: 0,
            recovery: false,
        }
    }

    fn reduce(&mut self, bytes_in_flight: u64) {
        self.slow_start.reset();
        self.threshold = (bytes_in_flight / 2).max(2 * self.config.mss);
        self.credit = 0;
    }
}

impl Controller for Reno {
    fn on_ack(&mut self, e: &Ack) {
        let mss = self.config.mss;
        if self.recovery {
            if e.recovery_done {
                self.window = self.threshold;
                self.recovery = false;
            } else if e.acked_bytes > 0 {
                self.window = (self.window.saturating_sub(e.acked_bytes) + mss).max(self.threshold + mss);
            } else if e.newly_delivered == 0 {
                // What was delivered selectively has already left the flight.
                // Without that, each duplicate stands for a segment that has.
                self.window = (self.window + mss).min(self.config.max_window);
            }
            return;
        }
        if e.acked_bytes == 0 {
            return;
        }
        if self.window < self.threshold {
            let (growth, exit) = self.slow_start.on_ack(e, mss);
            self.window += growth;
            if exit {
                self.threshold = self.window;
            }
        } else {
            self.credit += e.acked_bytes * mss;
            let growth = self.credit / self.window;
            self.credit %= self.window;
            self.window += growth;
        }
        self.window = self.window.min(self.config.max_window);
    }

    fn on_congestion(&mut self, _: Instant, bytes_in_flight: u64) {
        self.reduce(bytes_in_flight);
        self.window = (self.threshold + 3 * self.config.mss).min(self.config.max_window);
        self.recovery = true;
    }

    fn on_timeout(&mut self, _: Instant, bytes_in_flight: u64) {
        self.reduce(bytes_in_flight);
        self.window = self.config.mss;
        self.recovery = false;
    }

    fn set_mss(&mut self, mss: u64) {
        self.config.mss = mss;
        self.window = self.window.max(mss).min(self.config.max_window);
        self.threshold = self.threshold.max(2 * mss).min(self.config.max_window);
    }

    fn window(&self) -> u64 {
        self.window
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ack(acked_bytes: u64) -> Ack {
        Ack { acked_bytes, ..Ack::new(Instant::now()) }
    }

    #[test]
    fn grows_and_recovers() {
        let mut c = Reno::new(ControllerConfig::new(1000, 16 << 20));
        let (now, initial) = (Instant::now(), c.window());
        c.on_ack(&ack(1000));
        assert_eq!(c.window(), initial + 1000);
        c.on_congestion(now, 12_000);
        assert_eq!(c.window(), 9000);
        c.on_ack(&Ack { recovery_done: true, ..ack(1000) });
        assert_eq!(c.window(), 6000);
        (0..6).for_each(|_| c.on_ack(&ack(1000)));
        assert!((6900..=7100).contains(&c.window()), "{}", c.window());
        c.on_timeout(now, 12_000);
        assert_eq!(c.window(), 1000);
    }

    #[test]
    fn inflates_only_without_sack() {
        for (newly_delivered, growth) in [(0, 10_000), (1000, 0)] {
            let mut c = Reno::new(ControllerConfig::new(1000, 1 << 20));
            c.on_congestion(Instant::now(), 40_000);
            let before = c.window();
            (0..10).for_each(|_| c.on_ack(&Ack { in_recovery: true, newly_delivered, ..ack(0) }));
            assert_eq!(c.window(), before + growth);
        }
    }
}
