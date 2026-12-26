use std::time::{Duration, Instant};

use super::classic::Classic;
use super::{Cause, Decision, Detector, Event, Flight, Segment};
use crate::util::earliest;
use crate::wire::tcp::{after, before};

/// A probe that was sent and that nothing is known about yet.
struct Probe {
    end: u32,
    bytes: u32,
    retransmission: bool,
}

/// RACK-TLP, RFC 8985. The times are those of this side, so that TCP timestamps are
/// not needed.
pub(super) struct Rack {
    /// The last segment, by the time that it was sent, of those that arrived.
    latest: Option<(Instant, u32)>,
    last_sent: Option<Instant>,
    /// The highest sequence number that arrived.
    forward: Option<u32>,
    rtt: Duration,
    min_rtt: Option<(Duration, Instant)>,
    reordered: bool,
    multiplier: u32,
    /// For how many more recoveries the multiplier is kept.
    persist: u32,
    dsack_round: Option<u32>,
    probe: Option<Probe>,
    probed: bool,
    rtt_since_probe: bool,
    probe_at: Option<Instant>,
    /// Duplicate acknowledgements in a row that do not say what arrived.
    plain_duplicates: u32,
    /// Whether they have started the recovery.
    plain: bool,
}

/// Whether what was sent at `a` came after `b`.
fn sent_after(a: (Instant, u32), b: (Instant, u32)) -> bool {
    a.0 > b.0 || a.0 == b.0 && after(a.1, b.1)
}

impl Rack {
    pub fn new() -> Self {
        Rack {
            latest: None,
            last_sent: None,
            forward: None,
            rtt: Duration::ZERO,
            min_rtt: None,
            reordered: false,
            multiplier: 1,
            persist: 0,
            dsack_round: None,
            probe: None,
            probed: false,
            rtt_since_probe: false,
            probe_at: None,
            plain_duplicates: 0,
            plain: false,
        }
    }

    /// Adapts to reordering, which duplicates are a sign of.
    fn update_window(&mut self, e: &Event) {
        if self.dsack_round.is_some_and(|round| !before(e.una, round)) {
            self.dsack_round = None;
        }
        if e.cause == Cause::Ack && e.dsack.is_some() && self.dsack_round.is_none() {
            self.reordered = true;
            self.multiplier = (self.multiplier + 1).min(256);
            self.persist = 16;
            self.dsack_round = Some(e.next);
        } else if e.recovery_done && self.persist > 0 {
            self.persist -= 1;
            if self.persist == 0 {
                self.multiplier = 1;
            }
        }
    }

    /// Finds out whether a probe has repaired a loss.
    fn resolve_probe(&mut self, e: &Event) -> Option<u32> {
        let probe = self.probe.as_ref().filter(|p| e.cause == Cause::Ack && !before(e.una, p.end))?;
        let arrived_twice = e.dsack.is_some_and(|d| d.end == probe.end) || e.duplicates > 0 && !e.has_sack;
        let repaired = probe.retransmission && !arrived_twice;
        // At its very end, the acknowledgement can still be for the original.
        if repaired && !after(e.una, probe.end) {
            return None;
        }
        self.probe.take().filter(|_| repaired).map(|p| p.bytes)
    }

    /// A peer may support SACK and still not use it: that of gVisor, for example,
    /// reports what is out of order only until it has closed its side. The times say
    /// nothing then, but the rules of RFC 5681 and RFC 6582 still hold. Without
    /// them, each loss would have to wait for a timeout.
    fn count_plain_duplicates(&mut self, e: &Event) {
        if matches!(e.cause, Cause::Timeout | Cause::Reneging) || e.recovery_done {
            (self.plain_duplicates, self.plain) = (0, false);
        } else if e.cause != Cause::Ack {
        } else if e.has_sack {
            (self.plain_duplicates, self.plain) = (0, false);
        } else if e.acked > 0 {
            self.plain_duplicates = 0;
        } else if e.duplicates > 0 && e.dsack.is_none() {
            self.plain_duplicates += 1;
        }
    }

    fn detect_plain_loss(&mut self, e: &Event, flight: Flight<'_>, d: &mut Decision) {
        let fast = self.plain_duplicates == 3 && !e.in_recovery;
        let partial = self.plain && e.acked > 0 && e.in_recovery && !e.recovery_done;
        if e.cause != Cause::Ack || !fast && !partial {
            return;
        }
        if let Some(s) = flight.iter().next()
            && s.transmissions == 1
            && !s.repair
            && !s.lost
        {
            self.plain = true;
            d.lose(&s);
        }
    }

    /// When to probe, or whether to do it now.
    fn schedule_probe(&mut self, e: &Event, flight: Flight<'_>, d: &mut Decision) {
        let advanced = e.cause == Cause::Ack && e.acked > 0;
        if self.probe_at.is_none() || advanced {
            let interval = match e.srtt {
                None => Duration::from_secs(1),
                // The peer may delay the acknowledgement of a single segment.
                Some(srtt) if flight.len() == 1 => 2 * srtt + Duration::from_millis(200),
                Some(srtt) => 2 * srtt,
            };
            let base = self.last_sent.filter(|_| !advanced).unwrap_or(e.now);
            self.probe_at = earliest(Some(base + interval), e.rto_at);
        }
        if e.cause == Cause::Timer && self.probe_at.is_some_and(|at| e.now >= at) {
            d.probe = true;
            // If it cannot be sent, the timeout comes next.
            self.probed = true;
            self.probe_at = None;
        }
        d.next = self.probe_at;
    }
}

impl Detector for Rack {
    fn on_sent(&mut self, s: &Segment, next: u32, probe: bool) {
        if !s.data {
            return;
        }
        self.last_sent = Some(s.sent);
        if s.pmtu_repair {
            // A router may have dropped the probe since it was too large.
            self.probe = None;
            self.probe_at = None;
        }
        if probe {
            self.probe = Some(Probe {
                end: next,
                bytes: s.range.end.wrapping_sub(s.range.start),
                retransmission: s.transmissions > 1,
            });
            (self.probed, self.rtt_since_probe) = (true, false);
            self.probe_at = None;
        } else if s.transmissions == 1 {
            self.probe_at = None;
        }
    }

    fn on_delivered(&mut self, s: &Segment, now: Instant) {
        let rtt = now.saturating_duration_since(s.sent);
        if !s.data || rtt.is_zero() {
            return;
        }
        let min = self.min_rtt;
        if s.transmissions == 1 {
            if min.is_none_or(|(min, at)| {
                rtt < min || now.saturating_duration_since(at) > Duration::from_secs(10)
            }) {
                self.min_rtt = Some((rtt, now));
            }
            self.rtt_since_probe = true;
        } else if min.is_none_or(|(min, _)| rtt < min) {
            // That was for the original, section 6.2.
            return;
        }
        if self.forward.is_none_or(|forward| after(s.range.end, forward)) {
            self.forward = Some(s.range.end);
        } else if self.forward != Some(s.range.end) && s.transmissions == 1 {
            self.reordered = true;
        }
        if s.pmtu_repair {
            // This can be for the original, which was sent before data that seems to be
            // older than the replacement. That data is not late.
            return;
        }
        self.rtt = rtt;
        let latest = (s.sent, s.range.end);
        if self.latest.is_none_or(|other| sent_after(latest, other)) {
            self.latest = Some(latest);
        }
    }

    fn evaluate(&mut self, e: &Event, flight: Flight<'_>) -> Decision {
        if !e.sack {
            return Classic.evaluate(e, flight);
        }
        let reset = matches!(e.cause, Cause::Timeout | Cause::Reneging);
        if e.srtt.is_some() && !self.probed {
            self.rtt_since_probe = true;
        }
        self.update_window(e);
        let mut d = Decision { repaired: self.resolve_probe(e), ..Decision::default() };
        self.count_plain_duplicates(e);
        if e.in_recovery || reset {
            self.probe_at = None;
            self.probe = None;
        }
        if e.acked > 0 && self.probe.is_none() && self.rtt_since_probe {
            self.probed = false;
        }

        let sacked = flight.sacked();
        let window = if !self.reordered && (e.in_recovery || sacked >= 3) {
            Duration::ZERO
        } else {
            let min_rtt = self.min_rtt.map_or(Duration::ZERO, |m| m.0);
            (self.multiplier * min_rtt / 4).min(e.srtt.unwrap_or_default())
        };
        let mut reorder_at = None;
        for s in flight.iter() {
            if s.sacked || s.lost || s.repair {
                continue;
            }
            let due = s.sent + self.rtt + window;
            if e.cause == Cause::Reneging
                || e.cause == Cause::Timeout && (s.range.start == e.una || e.now >= due)
            {
                d.lose(&s);
            } else if self.latest.is_some_and(|latest| sent_after(latest, (s.sent, s.range.end))) {
                // What arrived may have been an original from before the replacement.
                // Only something from after the flight of the replacement proves a loss.
                if s.pmtu_repair && !self.forward.is_some_and(|forward| after(forward, s.retransmit_end)) {
                    continue;
                }
                if e.now >= due {
                    d.lose(&s);
                } else {
                    reorder_at = reorder_at.max(Some(due));
                }
            } else if s.transmissions == 1 {
                // What comes after this was sent even later. So this need not look at the
                // whole flight each time.
                break;
            }
        }
        if d.lost.is_empty() && sacked == 0 {
            self.detect_plain_loss(e, flight, &mut d);
        }
        if !d.lost.is_empty() || reset {
            self.probe_at = None;
        } else if reorder_at.is_some() {
            d.next = reorder_at;
        } else if !e.can_probe
            || e.in_recovery
            || sacked > 0
            || flight.is_empty()
            || self.probed
            || !self.rtt_since_probe
        {
            self.probe_at = None;
        } else {
            self.schedule_probe(e, flight, &mut d);
        }
        d
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::{event, segment};
    use super::*;
    use crate::SackBlock;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn waits_for_reordered_segments() {
        for seq in [100u32, 0xffff_fc00] {
            let start = Instant::now();
            let mut r = Rack::new();
            let mut flight = [segment(seq, start), segment(seq.wrapping_add(1000), start + MS)];
            flight[1].sacked = true;
            r.on_delivered(&flight[1], start + 11 * MS);
            let mut e =
                Event { has_sack: true, ..event(Cause::Ack, start + 11 * MS, seq, seq.wrapping_add(2000)) };
            let d = r.evaluate(&e, flight[..].into());
            assert!(d.lost.is_empty());
            assert_eq!(d.next, Some(start + 12 * MS + MS / 2));
            (e.cause, e.now) = (Cause::Timer, d.next.unwrap());
            assert_eq!(r.evaluate(&e, flight[..].into()).lost, [flight[0].range]);
        }
    }

    #[test]
    fn retransmissions_can_be_lost_too() {
        let start = Instant::now();
        let mut r = Rack::new();
        r.on_delivered(&segment(100, start), start + 10 * MS);
        let again = Segment { transmissions: 2, ..segment(1100, start + 20 * MS) };
        // Too early for the retransmission.
        r.on_delivered(&again, start + 21 * MS);
        assert_eq!(r.latest.unwrap().0, start);
        let later = Segment { transmissions: 2, sacked: true, ..segment(2100, start + 21 * MS) };
        r.on_delivered(&later, start + 31 * MS);
        let e = Event { in_recovery: true, ..event(Cause::Ack, start + 35 * MS, 1100, 3100) };
        assert_eq!(r.evaluate(&e, [again, later][..].into()).lost, [again.range]);
    }

    #[test]
    fn timeouts_spare_recent_segments() {
        let start = Instant::now();
        let mut r = Rack { rtt: 100 * MS, min_rtt: Some((100 * MS, start)), ..Rack::new() };
        let flight = [segment(1, start), segment(1001, start + 990 * MS)];
        let e = Event {
            in_recovery: true,
            srtt: Some(100 * MS),
            ..event(Cause::Timeout, start + 1000 * MS, 1, 2001)
        };
        assert_eq!(r.evaluate(&e, flight[..].into()).lost, [flight[0].range]);
    }

    #[test]
    fn duplicates_make_it_more_patient() {
        let start = Instant::now();
        let mut r = Rack { min_rtt: Some((40 * MS, start)), ..Rack::new() };
        let dsack = Some(SackBlock { start: 0, end: 1 });
        let mut e = Event { dsack, srtt: Some(40 * MS), ..event(Cause::Ack, start, 1, 3001) };
        r.evaluate(&e, [][..].into());
        r.evaluate(&e, [][..].into());
        assert_eq!((r.multiplier, r.reordered), (2, true), "once in a round");
        (e.una, e.next) = (3001, 6001);
        r.evaluate(&e, [][..].into());
        assert_eq!(r.multiplier, 3);
        let e = Event { sack: false, duplicates: 3, ..event(Cause::Ack, start, 1, 1001) };
        assert_eq!(r.evaluate(&e, [segment(1, start)][..].into()).lost.len(), 1);
    }

    #[test]
    fn probes_once_and_remembers_what_that_repaired() {
        let start = Instant::now();
        let mut r = Rack::new();
        r.on_delivered(&segment(1, start), start + 10 * MS);
        let mut flight = [segment(1001, start + 20 * MS), segment(2001, start + 20 * MS)];
        r.on_sent(&flight[1], 3001, false);
        let mut e = Event {
            rto_at: Some(start + 1000 * MS),
            can_probe: true,
            ..event(Cause::Ack, start + 20 * MS, 1001, 3001)
        };
        let d = r.evaluate(&e, flight[..].into());
        assert_eq!((d.probe, d.next), (false, Some(start + 40 * MS)));
        (e.cause, e.now) = (Cause::Timer, d.next.unwrap());
        let d = r.evaluate(&e, flight[..].into());
        assert!(d.probe && d.lost.is_empty());
        (flight[1].sent, flight[1].transmissions) = (e.now, 2);
        r.on_sent(&flight[1], 3001, true);
        let d = r.evaluate(&e, flight[..].into());
        assert_eq!((d.probe, d.next), (false, None));
        (e.cause, e.una, e.next, e.acked) = (Cause::Ack, 3001, 3001, 2000);
        assert_eq!(r.evaluate(&e, [][..].into()).repaired, None, "it can be for the original");
        (e.una, e.next, e.acked) = (4001, 4001, 1000);
        assert_eq!(r.evaluate(&e, [][..].into()).repaired, Some(1000));
    }

    #[test]
    fn smaller_replacements_need_new_evidence() {
        let start = Instant::now();
        let mut r = Rack::new();
        r.on_delivered(&segment(1, start), start + 10 * MS);
        let repaired = Segment {
            transmissions: 2,
            retransmit_end: 4001,
            pmtu_repair: true,
            ..segment(1001, start + 20 * MS)
        };
        let later = Segment { transmissions: 2, sacked: true, ..segment(2001, start + 21 * MS) };
        r.on_delivered(&later, start + 41 * MS);
        let e = event(Cause::Ack, start + 50 * MS, 1001, 4001);
        assert!(r.evaluate(&e, [repaired, later][..].into()).lost.is_empty());
        r.on_delivered(&segment(4001, start + 30 * MS), start + 50 * MS);
        assert_eq!(r.evaluate(&e, [repaired, later][..].into()).lost, [repaired.range]);
    }

    #[test]
    fn smaller_replacements_do_not_overtake_new_data() {
        let start = Instant::now();
        let mut r = Rack::new();
        r.on_delivered(&segment(1, start), start + MS);
        let fresh = segment(3001, start + 10 * MS);
        let acked = Segment {
            transmissions: 2,
            retransmit_end: 4001,
            pmtu_repair: true,
            sacked: true,
            ..segment(1001, start + 12 * MS)
        };
        r.on_delivered(&acked, start + 20 * MS);
        let e = Event { has_sack: true, srtt: Some(MS), ..event(Cause::Ack, start + 40 * MS, 1, 5001) };
        assert!(r.evaluate(&e, [acked, fresh][..].into()).lost.is_empty());
        let later = Segment { sacked: true, ..segment(4001, start + 13 * MS) };
        r.on_delivered(&later, start + 21 * MS);
        assert_eq!(r.evaluate(&e, [acked, fresh, later][..].into()).lost, [fresh.range]);
    }

    #[test]
    fn smaller_replacements_cancel_a_probe() {
        let start = Instant::now();
        let mut r = Rack::new();
        r.on_delivered(&segment(1, start), start + 10 * MS);
        let probe = Segment { transmissions: 2, ..segment(3001, start + 20 * MS) };
        r.on_sent(&probe, 4001, true);
        let mut replacement = Segment { transmissions: 3, pmtu_repair: true, sent: start + 30 * MS, ..probe };
        replacement.range.end -= 500;
        r.on_sent(&replacement, 5001, false);
        let e = Event { acked: 1000, ..event(Cause::Ack, start + 50 * MS, 5001, 5001) };
        assert_eq!(r.evaluate(&e, [][..].into()).repaired, None);
    }

    #[test]
    fn plain_duplicates() {
        let start = Instant::now();
        let flight = [100, 1100, 2100, 3100].map(|seq| segment(seq, start));
        let duplicate = |n| Event { duplicates: n, ..event(Cause::Ack, start + 10 * MS, 100, 4100) };
        let partial =
            Event { acked: 2000, in_recovery: true, ..event(Cause::Ack, start + 10 * MS, 2100, 4100) };

        let mut r = Rack::new();
        assert!(r.evaluate(&duplicate(1), flight[..].into()).lost.is_empty());
        assert!(r.evaluate(&duplicate(2), flight[..].into()).lost.is_empty());
        assert_eq!(r.evaluate(&duplicate(3), flight[..].into()).lost, [flight[0].range]);
        assert_eq!(r.evaluate(&partial, flight[2..].into()).lost, [flight[2].range]);
        r.evaluate(&Event { una: 4100, recovery_done: true, ..partial }, [][..].into());
        assert_eq!((r.plain, r.plain_duplicates), (false, 0));

        // Reports of duplicates are not signs of a loss.
        let dsack = Some(SackBlock { start: 0, end: 1 });
        let mut r = Rack::new();
        for n in 1..=5 {
            assert!(r.evaluate(&Event { dsack, ..duplicate(n) }, flight[..].into()).lost.is_empty());
        }
        // Neither are partial acknowledgements, if there is SACK.
        assert!(Rack::new().evaluate(&partial, flight[2..].into()).lost.is_empty());
        let mut sacked = flight;
        sacked[3].sacked = true;
        let mut r = Rack::new();
        for n in 1..=5 {
            let e = Event { has_sack: true, ..duplicate(n) };
            assert!(r.evaluate(&e, sacked[..].into()).lost.is_empty());
        }
    }
}
