use std::time::{Duration, Instant};

use super::hystart::HyStart;
use super::{Ack, Controller, ControllerConfig, Sent};

/// Its windows are in bytes, except for those of the cubic function, which are in
/// segments.
pub(super) struct Cubic {
    slow_start: HyStart,
    config: ControllerConfig,
    window: u64,
    threshold: u64,
    last_max: f64,
    origin: f64,
    k: f64,
    friendly: f64,
    credit: f64,
    epoch: Option<Instant>,
    idle: Option<Instant>,
    min_rtt: Option<Duration>,
    recovery: bool,
}

impl Cubic {
    pub fn new(config: ControllerConfig) -> Self {
        Cubic {
            slow_start: HyStart::default(),
            window: config.initial_window(),
            threshold: config.max_window,
            config,
            last_max: 0.0,
            origin: 0.0,
            k: 0.0,
            friendly: 0.0,
            credit: 0.0,
            epoch: None,
            idle: None,
            min_rtt: None,
            recovery: false,
        }
    }
}

impl Controller for Cubic {
    fn on_sent(&mut self, e: &Sent) {
        // Time without anything in flight does not count.
        if e.bytes_in_flight == 0
            && let (Some(idle), Some(epoch)) = (self.idle.take(), &mut self.epoch)
        {
            *epoch += e.now.saturating_duration_since(idle);
        }
    }

    fn on_ack(&mut self, e: &Ack) {
        if let Some(rtt) = e.rtt {
            self.min_rtt = Some(self.min_rtt.map_or(rtt, |min| min.min(rtt)));
        }
        if e.bytes_in_flight == 0 {
            self.idle = Some(e.now);
        }
        if self.recovery {
            self.recovery = !e.recovery_done;
            return;
        }
        if e.acked_bytes == 0 || e.app_limited {
            return;
        }
        let (mss, max_window) = (self.config.mss, self.config.max_window);
        if self.window < self.threshold {
            let (growth, exit) = self.slow_start.on_ack(e, mss);
            self.window = (self.window + growth).min(max_window);
            if exit {
                self.threshold = self.window;
            }
            return;
        }
        let window = self.window as f64 / mss as f64;
        let epoch = *self.epoch.get_or_insert_with(|| {
            self.friendly = window;
            self.k = ((self.last_max - window).max(0.0) / 0.4).cbrt();
            self.origin = self.last_max.max(window);
            e.now
        });
        let elapsed = e.now.saturating_duration_since(epoch) + self.min_rtt.unwrap_or_default();
        let target = 0.4 * (elapsed.as_secs_f64() - self.k).powi(3) + self.origin;
        // What Reno would have, with the same reduction: 3 * (1 - 0.7) / (1 + 0.7).
        self.friendly += (3.0 * 0.3 / 1.7) * (e.acked_bytes as f64 / mss as f64) / window;
        let target = target.max(self.friendly).min(1.5 * window);
        if target > window {
            self.credit += (target - window) / window * e.acked_bytes as f64;
            let growth = self.credit.floor();
            self.credit -= growth;
            self.window = (self.window + growth as u64).min(max_window);
        }
    }

    fn on_congestion(&mut self, _: Instant, bytes_in_flight: u64) {
        self.slow_start.reset();
        let window = self.window as f64 / self.config.mss as f64;
        // Makes room for others if it did not reach the last maximum.
        self.last_max = if window < self.last_max { window * 0.85 } else { window };
        self.window = ((self.window.min(bytes_in_flight) as f64 * 0.7) as u64).max(2 * self.config.mss);
        self.threshold = self.window;
        self.epoch = None;
        self.credit = 0.0;
        self.recovery = true;
    }

    fn on_timeout(&mut self, now: Instant, bytes_in_flight: u64) {
        self.on_congestion(now, bytes_in_flight);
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

    #[test]
    fn grows_with_time() {
        for rtt in [1, 100].map(Duration::from_millis) {
            let mut c = Cubic::new(ControllerConfig::new(1000, 16 << 20));
            let start = Instant::now();
            c.on_congestion(start, 10_000);
            assert_eq!(c.window(), 7000);
            c.on_ack(&Ack { recovery_done: true, ..Ack::new(start) });
            let ack = |now, bytes_in_flight| Ack {
                acked_bytes: 1000,
                rtt: Some(rtt),
                bytes_in_flight,
                ..Ack::new(now)
            };
            c.on_ack(&ack(start, 7000));
            let early = c.window();
            c.on_ack(&ack(start + Duration::from_secs(10), early));
            assert!(c.window() >= early + 400, "{early} to {}", c.window());
            c.on_congestion(start + Duration::from_secs(11), c.window());
            assert!(c.epoch.is_none());
        }
    }

    #[test]
    fn idle_time_does_not_count() {
        let mut c = Cubic::new(ControllerConfig::new(1000, 16 << 20));
        let start = Instant::now();
        c.on_congestion(start, 100_000);
        c.on_ack(&Ack { recovery_done: true, bytes_in_flight: 1, ..Ack::new(start) });
        c.on_ack(&Ack { acked_bytes: 1000, ..Ack::new(start) });
        let later = start + Duration::from_secs(100);
        c.on_sent(&Sent {
            now: later,
            bytes: 1000,
            bytes_in_flight: 0,
            delivered: 0,
            app_limited: true,
            idle_restart: true,
            retransmission: false,
        });
        assert_eq!(c.epoch, Some(later));
    }
}
