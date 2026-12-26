use super::{Cause, Decision, Detector, Event, Flight};
use crate::wire::tcp::before;

/// Duplicate and selective acknowledgements, and partial ones as in NewReno. This
/// does not claim to be all of RFC 6675.
pub(super) struct Classic;

impl Detector for Classic {
    fn evaluate(&mut self, e: &Event, flight: Flight<'_>) -> Decision {
        let mut d = Decision::default();
        match e.cause {
            Cause::Timer | Cause::Transmit => return d,
            Cause::Timeout | Cause::Reneging => {
                flight.iter().filter(|s| !s.sacked && !s.lost).for_each(|s| d.lose(&s));
                return d;
            }
            Cause::Ack => {}
        }
        if e.has_sack {
            // The highest sequence number with three segments that were received at or
            // after it. What was sent again is lost only if they were sent later.
            // So one pass is enough, however many there are.
            let (mut above, mut boundary) = (0, None);
            for s in flight.iter().rev() {
                if s.sacked {
                    above += u64::from(s.range.end.wrapping_sub(s.range.start));
                    if boundary.is_none() && above >= 3 * u64::from(e.mss) {
                        boundary = Some(s.range.start);
                    }
                } else if !s.repair
                    && !s.lost
                    && let Some(boundary) = boundary
                    && (s.transmissions <= 1 || !before(boundary, s.retransmit_end))
                {
                    d.lose(&s);
                }
            }
        }
        let fast = e.duplicates == 3 && !e.in_recovery;
        let partial = e.acked > 0 && e.in_recovery && !e.recovery_done;
        if d.lost.is_empty()
            && (fast || partial)
            && let Some(s) = flight.iter().find(|s| !s.sacked)
            && s.transmissions == 1
            && !s.repair
            && !s.lost
        {
            d.lose(&s);
        }
        d
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::{event, segment};
    use super::*;
    use std::time::Instant;

    #[test]
    fn decisions_are_bounded() {
        let now = Instant::now();
        let flight: Vec<_> = (0..100).map(|i| segment(i * 1000 + 1, now)).collect();
        let d = Classic.evaluate(&event(Cause::Timeout, now, 1, 100_001), flight[..].into());
        assert_eq!((d.lost.len(), d.more), (64, true));
    }

    #[test]
    fn repairs_are_lost_only_if_later_data_arrived() {
        const N: u32 = 1024;
        let now = Instant::now();
        let mut flight: Vec<_> = (0..N).map(|i| segment(i * 1000, now)).collect();
        for (i, s) in flight.iter_mut().enumerate() {
            s.sacked = true;
            if i % 4 == 0 && i < N as usize / 2 {
                (s.sacked, s.transmissions, s.retransmit_end) = (false, 2, N * 1000);
            }
        }
        flight[0].retransmit_end = (N - 3) * 1000;
        flight[4].retransmit_end = (N - 2) * 1000;
        let e = Event { has_sack: true, in_recovery: true, ..event(Cause::Ack, now, 0, N * 1000) };
        assert_eq!(Classic.evaluate(&e, flight[..].into()).lost, [flight[0].range]);
    }
}
