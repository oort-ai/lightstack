use std::time::Duration;

use super::{Conn, FlowKey, TcpState, event};
use crate::error::Error;
use crate::shared::Shared;
use crate::wire::tcp::{after, before};
use crate::wire::{TcpFlags, TcpSegment};

/// Whether a segment has to be answered with a reset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Done,
    Reset,
}

impl Conn {
    /// A connection for a SYN, or `None` if that asks for the impossible.
    pub fn from_syn(sh: &mut Shared, key: FlowKey, seg: &TcpSegment<'_>, deferred: bool) -> Option<Self> {
        // Smaller ones would turn every byte into a packet.
        if seg.options.mss.is_some_and(|mss| mss < 64) {
            return None;
        }
        let mut c = Conn::new(sh, key, TcpState::Pending);
        c.negotiate(sh, seg.seq, seg.window, &seg.options);
        if deferred {
            c.events |= event::INCOMING;
            c.end_at = Some(sh.now + sh.config.accept_timeout);
        } else {
            c.confirm(sh).expect("it is pending");
        }
        Some(c)
    }

    pub fn connect(sh: &mut Shared, key: FlowKey) -> Self {
        let mut c = Conn::new(sh, key, TcpState::SynSent);
        c.end_at = Some(sh.now + sh.config.handshake_timeout);
        c.pump(sh);
        c
    }

    /// Whether a SYN, which is not for this connection, starts another one in its place.
    pub fn yields_to(&self, seg: &TcpSegment<'_>) -> bool {
        match self.state {
            // The peer gave up, and tries again.
            TcpState::Pending => seg.seq.wrapping_add(1) != self.rcv_nxt,
            // RFC 9293, section 3.10.7.4, and RFC 6191.
            TcpState::TimeWait => {
                !before(seg.seq, self.rcv_nxt)
                    || self.timestamps
                        && seg.options.timestamps.is_some_and(|(value, _)| after(value, self.ts_recent))
            }
            _ => false,
        }
    }

    /// Handles a segment from the peer, RFC 9293, section 3.10.7.
    pub fn segment(&mut self, sh: &mut Shared, seg: &TcpSegment<'_>) -> Verdict {
        let (syn, rst, fin) =
            (seg.flags.has(TcpFlags::SYN), seg.flags.has(TcpFlags::RST), seg.flags.has(TcpFlags::FIN));
        match self.state {
            TcpState::Closed => return Verdict::Done,
            TcpState::Pending => {
                if rst && seg.seq == self.rcv_nxt {
                    self.finish(sh, Some(Error::Reset));
                }
                return Verdict::Done;
            }
            TcpState::SynSent => return self.segment_syn_sent(sh, seg),
            TcpState::SynReceived if syn && !rst && seg.seq.wrapping_add(1) == self.rcv_nxt => {
                // The answer got lost.
                if !self.segments.is_empty() {
                    self.resend(sh, 0);
                }
                return Verdict::Done;
            }
            _ => {}
        }
        if self.timestamps && !rst {
            // RFC 7323, section 5.
            let Some((value, _)) = seg.options.timestamps else { return Verdict::Done };
            let outdated =
                sh.now.saturating_duration_since(self.ts_recent_at) > Duration::from_secs(24 * 86_400);
            if before(value, self.ts_recent) && !outdated {
                self.send_challenge(sh);
                return Verdict::Done;
            }
            if !after(seg.seq, self.last_ack_sent) {
                (self.ts_recent, self.ts_recent_at) = (value, sh.now);
            }
        }
        if self.state == TcpState::TimeWait {
            self.segment_time_wait(sh, seg);
            return Verdict::Done;
        }
        if rst {
            // RFC 5961, section 3.2.
            if seg.seq == self.rcv_nxt {
                self.finish(sh, Some(if self.handshaking() { Error::Refused } else { Error::Reset }));
            } else if !before(seg.seq, self.rcv_nxt) && before(seg.seq, self.rcv_adv) {
                self.send_challenge(sh);
            }
            return Verdict::Done;
        }
        let len = seg.sequence_len();
        let acceptable = seg.seq == self.rcv_nxt
            || if len > 0 {
                before(seg.seq, self.rcv_adv) && after(seg.seq.wrapping_add(len), self.rcv_nxt)
            } else {
                // A peer that has filled the window acknowledges from its right edge.
                !before(seg.seq, self.rcv_nxt) && !after(seg.seq, self.rcv_adv)
            };
        if !acceptable || syn {
            if seg.payload.is_empty() || syn {
                if len == 0 || syn {
                    self.send_challenge(sh);
                } else {
                    self.send_ack(sh);
                }
                return Verdict::Done;
            }
            if self.sack && before(seg.seq, self.rcv_nxt) {
                self.note_duplicate(seg.seq, seg.payload.len());
            }
            self.send_ack(sh);
            return Verdict::Done;
        }
        if !seg.flags.has(TcpFlags::ACK) {
            return Verdict::Done;
        }
        let una = self.snd_una;
        if after(seg.ack, self.snd_nxt) {
            if self.state == TcpState::SynReceived {
                return Verdict::Reset;
            }
            self.send_challenge(sh);
            return Verdict::Done;
        }
        if self.state == TcpState::SynReceived {
            if seg.ack != self.iss.wrapping_add(1) {
                return Verdict::Reset;
            }
            self.process_ack(sh, seg);
            self.establish(sh);
        } else {
            self.process_ack(sh, seg);
        }
        if self.state == TcpState::Closed {
            return Verdict::Done;
        }
        let data_end = seg.seq.wrapping_add(seg.payload.len() as u32);
        if self.orphaned() && !seg.payload.is_empty() && !self.recv_fin && after(data_end, self.rcv_nxt) {
            // Nobody will read this. The peer may as well stop now.
            self.send_reset(sh);
            self.finish(sh, None);
            return Verdict::Done;
        }
        if self.snd_una != una {
            self.watch_teardown(sh);
        }
        self.last_active = sh.now;
        (self.keepalives, self.persist_probes) = (0, 0);
        if !seg.payload.is_empty() || fin {
            self.receive(sh, seg.seq, seg.payload, fin);
        }
        self.pump(sh);
        Verdict::Done
    }

    fn segment_syn_sent(&mut self, sh: &mut Shared, seg: &TcpSegment<'_>) -> Verdict {
        let (has_ack, rst) = (seg.flags.has(TcpFlags::ACK), seg.flags.has(TcpFlags::RST));
        if has_ack && (seg.ack != self.iss.wrapping_add(1) || seg.ack != self.snd_nxt) {
            return if rst { Verdict::Done } else { Verdict::Reset };
        }
        if rst {
            if has_ack {
                self.finish(sh, Some(Error::Refused));
            }
            return Verdict::Done;
        }
        if !seg.flags.has(TcpFlags::SYN) || seg.options.mss.is_some_and(|mss| mss < 64) {
            return Verdict::Done;
        }
        self.negotiate(sh, seg.seq, seg.window, &seg.options);
        if !has_ack {
            // Both sides connect at the same time.
            self.state = TcpState::SynReceived;
            if !self.segments.is_empty() {
                self.resend(sh, 0);
            }
            return Verdict::Done;
        }
        self.process_ack(sh, seg);
        self.establish(sh);
        self.send_ack(sh);
        let fin = seg.flags.has(TcpFlags::FIN);
        if !seg.payload.is_empty() || fin {
            self.receive(sh, self.rcv_nxt, seg.payload, fin);
        }
        self.pump(sh);
        Verdict::Done
    }

    fn segment_time_wait(&mut self, sh: &mut Shared, seg: &TcpSegment<'_>) {
        if seg.flags.has(TcpFlags::RST) {
            // The peer has forgotten the connection.
            if seg.seq == self.rcv_nxt {
                self.finish(sh, None);
            }
        } else if seg.flags.has(TcpFlags::SYN) {
            self.send_challenge(sh);
        } else if seg.flags.has(TcpFlags::FIN) && seg.seq.wrapping_add(seg.sequence_len()) == self.rcv_nxt {
            // It did not get the last acknowledgement.
            self.send_ack(sh);
            self.end_at = Some(sh.now + sh.config.time_wait);
        }
    }
}
