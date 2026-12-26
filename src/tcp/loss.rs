use super::{Conn, TcpState, seg_flag};
use crate::congestion::Lost;
use crate::recovery::{Cause, Event, Flight};
use crate::shared::Shared;
use crate::wire::tcp::{after, before};
use crate::wire::{SackBlock, TcpFlags};

impl Conn {
    /// Asks the detector, and returns whether something has to be sent again. A loss
    /// that a probe has repaired only counts for the congestion control.
    pub(super) fn detect_loss(
        &mut self,
        sh: &mut Shared,
        cause: Cause,
        acked: u64,
        has_sack: bool,
        dsack: Option<SackBlock>,
        duplicate: bool,
    ) -> bool {
        if self.state == TcpState::Closed {
            return false;
        }
        // Nothing that the classic way would look at. This is so for nearly every packet.
        if !self.watched
            && (matches!(cause, Cause::Transmit | Cause::Timer)
                || cause == Cause::Ack && !self.recovering && !has_sack && !duplicate)
        {
            return false;
        }
        let now = sh.now;
        let (was_recovering, prior_flight) = (self.recovering, self.in_flight);
        let (mut new_loss, mut repeated) = (false, false);
        let mut event = Event {
            cause,
            now,
            una: self.snd_una,
            next: self.snd_nxt,
            mss: self.mss() as u32,
            acked,
            duplicates: if duplicate { self.duplicates } else { 0 },
            srtt: self.srtt,
            rto_at: self.rto_at,
            sack: self.sack,
            has_sack,
            dsack,
            in_recovery: self.recovering,
            recovery_done: self.recovering && !before(self.snd_una, self.recover),
            can_probe: !self.handshaking()
                && self.peer_window > 0
                && !self.output_waiting
                && self.turn.is_none(),
        };
        debug_assert_eq!(self.sacked_segments, self.segments.iter().filter(|s| s.is_sacked()).count());
        // Each round marks some of them, unless a detector does not do its part.
        for _ in 0..=self.segments.len() {
            let decision =
                self.detector.evaluate(&event, Flight::of(&self.segments, self.sacked_segments, sh.epoch));
            self.detector_at = decision.next;
            if !decision.lost.is_empty() || decision.repaired.is_some() {
                new_loss |= !decision.lost.is_empty();
                if !self.recovering && cause != Cause::Timeout {
                    self.begin_recovery(sh);
                }
                if let Some(bytes) = decision.repaired {
                    self.lost += u64::from(bytes);
                    self.undo.valid = false;
                }
                for range in &decision.lost {
                    let i = self.segments.partition_point(|s| before(s.seq, range.start));
                    if let Some(s) = self.segments.get(i)
                        && (s.seq, s.end()) == (range.start, range.end)
                    {
                        repeated |= s.transmissions > 1 && !s.is_lost();
                        self.mark_lost(sh, i);
                    }
                }
            }
            if decision.probe {
                self.send_tail_probe(sh);
            }
            if !decision.more {
                break;
            }
            event.in_recovery = self.recovering;
            (event.recovery_done, event.dsack) = (false, None);
        }
        if was_recovering && repeated && !matches!(cause, Cause::Timeout | Cause::Reneging) {
            self.undo.valid = false;
            self.controller.on_congestion(now, prior_flight);
        }
        new_loss
    }

    pub(super) fn begin_recovery(&mut self, sh: &Shared) {
        self.recovering = true;
        self.recover = self.snd_nxt;
        (self.undo.count, self.undo.proof, self.undo.valid) = (0, 0, true);
        self.controller.on_congestion(sh.now, self.snd_nxt.wrapping_sub(self.snd_una).into());
    }

    fn mark_lost(&mut self, sh: &Shared, i: usize) {
        let s = &mut self.segments[i];
        if s.is_lost() {
            return;
        }
        if self.undo.valid {
            if s.transmissions != 1 || self.undo.count == self.undo.ranges.len() {
                self.undo.valid = false;
            } else {
                self.undo.ranges[self.undo.count] = SackBlock { start: s.seq, end: s.end() };
                self.undo.count += 1;
            }
        }
        s.flags = (s.flags | seg_flag::LOST) & !seg_flag::PMTU_REPAIR;
        let size = u64::from(s.size());
        if !s.is_sacked() {
            self.in_flight -= size;
        }
        self.lost += size;
        self.controller.on_lost(&Lost {
            now: sh.now,
            lost_bytes: size,
            delivered: self.delivered,
            sample_lost: self.lost - s.lost_before,
            tx_in_flight: u64::from(s.tx_in_flight),
            app_limited: s.is_app_limited(),
        });
        let seq = s.seq;
        self.note_repair(seq);
    }

    /// Sends the first segment that was lost, whatever the window says.
    pub(super) fn retransmit(&mut self, sh: &mut Shared) {
        if let Some(i) = self.segments.iter().position(|s| s.is_lost() && !s.is_sacked()) {
            self.resend(sh, i);
        } else if let Some(i) = self.segments.iter().position(|s| !s.is_sacked()) {
            self.mark_lost(sh, i);
            self.resend(sh, i);
        }
    }

    fn send_tail_probe(&mut self, sh: &mut Shared) {
        if self.peer_window == 0 || self.output_waiting {
            return;
        }
        // New data, even if the congestion window is full, or else the last segment.
        let mss = self.mss();
        let unsent = if self.fin_sent { 0 } else { self.data_end().wrapping_sub(self.snd_nxt) as usize };
        let len = unsent.min(mss);
        let right = self.snd_una.wrapping_add(self.peer_window);
        let sent = if len > 0 && !after(self.snd_nxt.wrapping_add(len as u32), right) {
            self.send_new(sh, len, mss, TcpFlags::default()).then(|| self.segments.len() - 1)
        } else {
            let last = self
                .segments
                .iter()
                .rposition(|s| s.len > 0 && !s.is_sacked() && !s.is_lost() && !s.is_repair());
            last.filter(|&i| self.resend(sh, i))
        };
        if let Some(i) = sent {
            self.tail_probes += 1;
            let description = self.segments[i].describe(sh.epoch);
            self.detector.on_sent(&description, self.snd_nxt, true);
            self.rto_at = Some(sh.now + self.rto);
        }
    }

    /// A duplicate is evidence for one segment, and not that every loss was none.
    /// That needs a duplicate for each of them, which was sent again only once,
    /// and that everything has arrived.
    pub(super) fn prove_spurious(&mut self, sh: &Shared, dsack: SackBlock) {
        let undo = &mut self.undo;
        if !undo.valid || undo.count == 0 {
            return;
        }
        for (i, range) in undo.ranges[..undo.count].iter().enumerate() {
            if *range == dsack {
                undo.proof |= 1 << i;
            }
        }
        if u32::from(undo.proof) != (1 << undo.count) - 1 || before(self.snd_una, self.recover) {
            return;
        }
        undo.valid = false;
        if self.controller.on_spurious_recovery(sh.now, self.delivered) {
            self.spurious_recoveries += 1;
        }
    }
}
