use std::time::Instant;

use super::{Conn, MAX_RETRIES, MAX_RTO, TcpState};
use crate::error::Error;
use crate::recovery::Cause;
use crate::shared::Shared;
use crate::util::earliest;

impl Conn {
    /// When [`on_timer`](Self::on_timer) should be called.
    pub fn deadline(&self, sh: &Shared) -> Option<Instant> {
        if self.state == TcpState::Closed {
            return None;
        }
        // While there is no room for packets, only the last deadline counts.
        if self.output_waiting {
            return self.end_at;
        }
        let mut at = earliest(self.end_at, self.ack_at);
        if self.state != TcpState::TimeWait {
            at = earliest(at, self.send_at);
            at = earliest(at, self.renege_at);
            at = earliest(at, self.persist_at);
            at = earliest(at, self.keepalive_at(sh));
            if self.can_time_out() {
                at = earliest(at, earliest(self.rto_at, self.detector_at));
            }
        }
        at
    }

    /// While the peer accepts nothing, it is asked for its window instead.
    fn can_time_out(&self) -> bool {
        self.peer_window > 0 || self.handshaking()
    }

    fn keepalive_at(&self, sh: &Shared) -> Option<Instant> {
        let idle = sh.config.keepalive_idle?;
        let open = matches!(self.state, TcpState::Established | TcpState::CloseWait | TcpState::FinWait2);
        (open && self.snd_una == self.send_end())
            .then(|| self.last_active + if self.keepalives > 0 { sh.config.keepalive_interval } else { idle })
    }

    pub fn on_timer(&mut self, sh: &mut Shared) {
        let now = sh.now;
        let due = |at: Option<Instant>| at.is_some_and(|at| at <= now);
        if self.state == TcpState::Closed {
            return;
        }
        if due(self.end_at) {
            if self.state == TcpState::TimeWait {
                return self.finish(sh, None);
            }
            if self.state != TcpState::SynSent {
                self.send_reset(sh);
            }
            return self.finish(sh, Some(Error::TimedOut));
        }
        if self.output_waiting {
            return;
        }
        if self.ack_pending > 0 && self.ack_at.is_none_or(|at| at <= now) {
            self.send_ack(sh);
        }
        if self.state == TcpState::TimeWait {
            return;
        }
        if due(self.renege_at) {
            self.renege_at = None;
            if self.segments.front().is_some_and(|s| s.is_sacked()) {
                if !self.recovering {
                    self.begin_recovery(sh);
                }
                self.undo.valid = false;
                (0..self.segments.len()).for_each(|i| self.set_sacked(i, false));
                self.detect_loss(sh, Cause::Reneging, 0, false, None, false);
            }
        }
        if due(self.detector_at) && self.can_time_out() {
            self.detector_at = None;
            if self.detect_loss(sh, Cause::Timer, 0, false, None, false) {
                self.retransmit(sh);
            }
        }
        if due(self.rto_at) && self.can_time_out() {
            self.retries += 1;
            if self.retries > MAX_RETRIES {
                self.send_reset(sh);
                return self.finish(sh, Some(Error::TimedOut));
            }
            self.on_retransmission_timeout(sh);
        }
        if due(self.persist_at) {
            self.persist_probes += 1;
            if self.persist_probes > MAX_RETRIES {
                self.send_reset(sh);
                return self.finish(sh, Some(Error::TimedOut));
            }
            self.send_probe(sh);
            let wait = self.rto * (1 << (self.persist_probes - 1).min(6));
            self.persist_at = Some(now + wait.min(MAX_RTO));
        }
        if due(self.keepalive_at(sh)) {
            if self.keepalives >= sh.config.keepalive_probes {
                self.send_reset(sh);
                return self.finish(sh, Some(Error::TimedOut));
            }
            self.send_probe(sh);
            self.keepalives += 1;
            self.last_active = now;
        }
        self.pump(sh);
    }

    fn on_retransmission_timeout(&mut self, sh: &mut Shared) {
        let now = sh.now;
        if self.handshaking() {
            // This says nothing yet about how much the path can take.
            if !self.segments.is_empty() {
                self.resend(sh, 0);
            }
        } else {
            // Until all of this has arrived, partial acknowledgements show the next
            // hole, which then need not wait for another timeout.
            self.recovering = true;
            self.recover = self.snd_nxt;
            (self.undo.valid, self.duplicates) = (false, 0);
            self.controller.on_timeout(now, self.snd_nxt.wrapping_sub(self.snd_una).into());
            // What was acknowledged selectively is still worth something. But
            // the peer may have discarded the first segment.
            if !self.segments.is_empty() {
                self.set_sacked(0, false);
            }
            self.detect_loss(sh, Cause::Timeout, 0, false, None, false);
            self.retransmit(sh);
        }
        self.rto = (2 * self.rto).min(MAX_RTO);
        self.rto_at = Some(now + self.rto);
    }
}
