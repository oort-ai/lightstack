use std::time::Duration;

use super::Ack;
use crate::wire::tcp::before;

/// HyStart++, RFC 9406: ends the slow start when the delay grows, after a while of
/// a more careful one.
///
/// A round ends at what was the next sequence number when it began. The amount
/// that was delivered would not do, since selective acknowledgements can come for
/// data after a hole.
#[derive(Default)]
pub(super) struct HyStart {
    end: Option<u32>,
    last_min: Option<Duration>,
    current_min: Option<Duration>,
    baseline: Option<Duration>,
    samples: u32,
    /// The rounds of the careful slow start, if that has begun.
    careful: Option<u32>,
}

impl HyStart {
    /// By how much the window grows, and whether the slow start is over.
    pub fn on_ack(&mut self, e: &Ack, mss: u64) -> (u64, bool) {
        const SAMPLES: u32 = 8;
        // Nothing paces what is sent, so a single acknowledgement counts for 8 segments.
        let mut growth = e.acked_bytes.min(8 * mss);
        if self.careful.is_some() {
            growth /= 4;
        }
        if self.end.is_none() && e.acked_bytes <= 1 {
            // That was for a SYN.
            return (growth, false);
        }
        let end = *self.end.get_or_insert(e.next_seq);
        if let Some(rtt) = e.rtt {
            self.current_min = Some(self.current_min.map_or(rtt, |min| min.min(rtt)));
            self.samples += 1;
        }
        if self.samples >= SAMPLES
            && let Some(current) = self.current_min
        {
            if self.careful.is_some() {
                if self.baseline.is_some_and(|baseline| current < baseline) {
                    (self.careful, self.baseline) = (None, None);
                }
            } else if let Some(last) = self.last_min {
                let threshold = (last / 8).clamp(Duration::from_millis(4), Duration::from_millis(16));
                if current >= last + threshold {
                    (self.careful, self.baseline) = (Some(0), Some(current));
                }
            }
        }
        let mut exit = false;
        if !before(e.ack, end) {
            if let Some(rounds) = &mut self.careful {
                *rounds += 1;
                if *rounds == 5 {
                    exit = true;
                    self.careful = None;
                }
            }
            self.last_min = self.current_min.take();
            self.samples = 0;
            self.end = Some(e.next_seq);
        }
        (growth, exit)
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::super::{CongestionControl, Controller, ControllerConfig};
    use super::*;
    use std::time::Instant;

    const MS: Duration = Duration::from_millis(1);

    /// Acknowledges a segment at a time, 8 in a round.
    struct SlowStart {
        controller: Box<dyn Controller>,
        acked: u32,
        base: u32,
        now: Instant,
    }

    impl SlowStart {
        fn ack(&mut self, rtt: Option<Duration>) -> u64 {
            self.acked += 1000;
            self.now += MS;
            let before = self.controller.window();
            self.controller.on_ack(&Ack {
                acked_bytes: 1000,
                rtt,
                ack: self.base.wrapping_add(self.acked),
                next_seq: self.base.wrapping_add((self.acked / 8000 + 1) * 8000),
                bytes_in_flight: before,
                ..Ack::new(self.now)
            });
            self.controller.window() - before
        }

        fn round(&mut self, rtt: Duration) {
            (0..8).for_each(|_| _ = self.ack(Some(rtt)));
        }
    }

    fn each(test: impl Fn(SlowStart)) {
        for kind in [CongestionControl::Reno, CongestionControl::Cubic] {
            for base in [1, 0xffff_f000] {
                let controller = kind.build(ControllerConfig::new(1000, 16 << 20));
                test(SlowStart { controller, acked: 0, base, now: Instant::now() });
            }
        }
    }

    #[test]
    fn delay_slows_the_growth_and_can_turn_out_to_be_spurious() {
        each(|mut s| {
            s.round(100 * MS);
            s.round(120 * MS);
            assert_eq!(s.ack(Some(120 * MS)), 250);
            s.round(100 * MS);
            assert_eq!(s.ack(Some(100 * MS)), 1000);
        });
    }

    #[test]
    fn persistent_delay_ends_the_slow_start() {
        each(|mut s| {
            s.round(100 * MS);
            // The round in which it begins counts.
            (0..5).for_each(|_| s.round(120 * MS));
            assert!(s.ack(Some(120 * MS)) < 250);
        });
    }

    #[test]
    fn small_delays_do_not_count() {
        each(|mut s| {
            s.round(2 * MS);
            s.round(5 * MS);
            assert_eq!(s.ack(Some(5 * MS)), 1000);
        });
    }

    #[test]
    fn only_measurements_count() {
        each(|mut s| {
            s.round(100 * MS);
            (0..7).for_each(|_| _ = s.ack(Some(120 * MS)));
            s.ack(None);
            assert_eq!(s.ack(Some(120 * MS)), 1000);
        });
    }
}
