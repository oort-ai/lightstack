use std::time::{Duration, Instant};

use super::{Conn, MAX_RTO, MAX_SEGMENTS, MIN_RTO, SEGMENT_CHARGE, SendSegment, TcpState, event, seg_flag};
use crate::congestion::Ack;
use crate::recovery::Cause;
use crate::shared::Shared;
use crate::wire::tcp::{after, before};
use crate::wire::{TcpFlags, TcpSegment};

/// What an acknowledgement has delivered, and the segment of it that was sent last,
/// as it was before anything changed.
#[derive(Default)]
struct Sample {
    segment: Option<SendSegment>,
    bytes: u64,
}

impl Conn {
    /// Counts the first `n` bytes of a segment as delivered.
    fn credit(&mut self, sample: &mut Sample, i: usize, n: u32, now: Instant, epoch: Instant) {
        let s = &self.segments[i];
        if n <= u32::from(s.delivered_bytes) {
            return;
        }
        if self.watched {
            let mut description = s.describe(epoch);
            description.range.end = s.seq.wrapping_add(n);
            self.detector.on_delivered(&description, now);
        }
        sample.bytes += u64::from(n - u32::from(s.delivered_bytes));
        if sample.segment.is_none_or(|other| s.sent_ns >= other.sent_ns) {
            sample.segment = Some(*s);
        }
    }

    /// Handles what a segment says about what was sent. Its acknowledgement must not
    /// be for something that was not sent.
    pub(super) fn process_ack(&mut self, sh: &mut Shared, seg: &TcpSegment<'_>) {
        let now = sh.now;
        let (ack, seq) = (seg.ack, seg.seq);
        let mut options = seg.options;
        let dsack = if self.sack { options.split_dsack(ack) } else { None };
        let blocks = options.sack_blocks();
        if before(ack, self.snd_una) {
            if let Some(dsack) = dsack {
                self.detect_loss(sh, Cause::Ack, 0, !blocks.is_empty(), Some(dsack), false);
                self.prove_spurious(sh, dsack);
            }
            return;
        }

        let prior_flight = self.in_flight;
        let old_window = self.peer_window;
        let scale = if seg.flags.has(TcpFlags::SYN) { 0 } else { self.peer_scale.unwrap_or(0) };
        let window = u32::from(seg.window) << scale;
        if after(seq, self.snd_wl1) || seq == self.snd_wl1 && !before(ack, self.snd_wl2) {
            self.peer_window = window;
            (self.snd_wl1, self.snd_wl2) = (seq, ack);
        }
        if self.segments.is_empty() && !self.recovering && dsack.is_none() {
            // Nothing was sent that this could be about. This side mostly receives.
            return;
        }

        let mut sample = Sample::default();
        let valid_sack = self.sack
            && !blocks.is_empty()
            && blocks
                .iter()
                .all(|b| before(b.start, b.end) && !before(b.start, ack) && !after(b.end, self.snd_nxt));
        // A segment that was sent only once and has just been reported tells the round trip
        // time, too: such a report does not wait for the holes before it.
        let mut sack_rtt = None;
        if valid_sack {
            for block in blocks {
                let start = self.segments.partition_point(|s| before(s.seq, block.start));
                for i in start..self.segments.len() {
                    let s = &self.segments[i];
                    if after(s.end(), block.end) {
                        break;
                    }
                    if !s.is_sacked() {
                        let size = s.size();
                        if s.transmissions == 1 {
                            let rtt = Duration::from_nanos(sh.now_ns().saturating_sub(s.sent_ns));
                            sack_rtt = Some(sack_rtt.map_or(rtt, |other: Duration| other.min(rtt)));
                        }
                        self.credit(&mut sample, i, size, now, sh.epoch);
                        self.segments[i].delivered_bytes = size as u16;
                        self.set_sacked(i, true);
                    }
                }
            }
        }

        let acked = u64::from(ack.wrapping_sub(self.snd_una));
        let mut rtt = None;
        if acked > 0 {
            rtt = self.advance(sh, &mut sample, ack);
        }
        let rtt = rtt.or(sack_rtt.filter(|rtt| !rtt.is_zero()));
        // If it stops at data that was acknowledged selectively, the peer has
        // probably discarded that. But a later acknowledgement may just have
        // been faster, so it gets some time.
        let head_sacked = self.segments.front().is_some_and(|s| s.is_sacked());
        let suspicious = acked > 0 && head_sacked;
        if !head_sacked {
            self.renege_at = None;
        } else if suspicious && self.renege_at.is_none() {
            let grace = (self.srtt.unwrap_or_default() / 2).max(Duration::from_millis(10));
            self.renege_at = Some(now + grace);
        }
        self.delivered += sample.bytes;
        if sample.bytes > 0 {
            self.delivered_at = now;
        }
        if self.delivered > self.app_limited_until {
            self.app_limited_until = 0;
        }
        if let Some(rtt) = rtt {
            self.update_rtt(rtt);
        } else if self.timestamps
            && acked > 0
            && let Some((_, echo)) = options.timestamps
        {
            // It says which of the transmissions it is for, if not very precisely.
            let elapsed = sh.timestamp().wrapping_sub(echo);
            if elapsed < 60_000 {
                self.update_rtt(Duration::from_millis(elapsed.max(1).into()));
            }
        }
        let pure = seg.payload.is_empty() && !seg.flags.has(TcpFlags::FIN | TcpFlags::SYN);
        let duplicate = acked == 0 && pure && window == old_window && self.snd_una != self.snd_nxt;
        if duplicate {
            self.duplicates += 1;
        }
        let new_loss = self.detect_loss(sh, Cause::Ack, acked, valid_sack, dsack, duplicate);
        let mut event = Ack {
            acked_bytes: acked,
            newly_delivered: sample.bytes,
            prior_in_flight: prior_flight,
            delivered: self.delivered,
            prior_delivered: self.delivered - sample.bytes,
            rtt,
            ack,
            next_seq: self.snd_nxt,
            cwnd_limited: self.window_limited || prior_flight >= self.controller.window(),
            pacing_delay: self.pace_at.map_or(Duration::ZERO, |at| at.saturating_duration_since(now)),
            in_recovery: self.recovering,
            ..Ack::new(now)
        };
        self.window_limited = false;
        if let Some(s) = &sample.segment {
            event.prior_delivered = s.delivered;
            event.sample_delivered = self.delivered - s.delivered;
            event.sample_lost = self.lost - s.lost_before;
            event.tx_in_flight = u64::from(s.tx_in_flight);
            event.app_limited = s.is_app_limited();
            let interval_ns = sh
                .now_ns()
                .saturating_sub(s.delivered_at_ns)
                .max(s.sent_ns.saturating_sub(s.first_flight_ns));
            if interval_ns > 0 {
                self.first_flight = sh.instant(s.sent_ns);
                if !suspicious {
                    let interval = Duration::from_nanos(interval_ns);
                    event.delivery_rate = (event.sample_delivered as f64 / interval.as_secs_f64()) as u64;
                }
            }
        }
        if new_loss {
            self.retransmit(sh);
        }
        if let Some(dsack) = dsack {
            self.prove_spurious(sh, dsack);
        }
        if acked == 0 {
            if self.recovering && duplicate || sample.bytes > 0 {
                self.tell_controller(event);
            }
            return;
        }
        let recovered = self.recovering && !before(ack, self.recover);
        event.in_recovery = self.recovering;
        event.recovery_done = recovered;
        self.tell_controller(event);
        self.recovering &= !recovered;
        self.rto_at = (self.snd_una != self.snd_nxt).then(|| now + self.rto);
        self.check_writable(sh);
    }

    /// Tells the application that it can send more, if it waits for that and there
    /// is room for more than a few bytes.
    pub fn check_writable(&mut self, sh: &Shared) {
        let limit = sh.config.send_buffer;
        if self.write_signal && !self.memory_waiting && limit - self.tx.len() >= (limit / 4).min(65_536) {
            self.write_signal = false;
            self.events |= event::WRITABLE;
        }
    }

    fn tell_controller(&mut self, mut event: Ack) {
        event.bytes_in_flight = self.in_flight;
        event.lost_bytes = self.lost - self.lost_reported;
        self.lost_reported = self.lost;
        self.controller.on_ack(&event);
    }

    /// Moves the cumulative acknowledgement, and returns the round trip time if it is
    /// clear which transmission it is for.
    fn advance(&mut self, sh: &mut Shared, sample: &mut Sample, ack: u32) -> Option<Duration> {
        let now = sh.now;
        let now_ns = sh.now_ns();
        self.snd_una = ack;
        (self.duplicates, self.retries) = (0, 0);
        let (mut rtt, mut ambiguous, mut fin) = (None, false, false);
        while let Some(&s) = self.segments.front()
            && after(ack, s.seq)
        {
            let n = ack.wrapping_sub(s.seq).min(s.size());
            self.credit(sample, 0, n, now, sh.epoch);
            if s.transmissions == 1 {
                let ns = now_ns.saturating_sub(s.sent_ns);
                rtt = (ns > 0).then(|| Duration::from_nanos(ns));
            } else {
                ambiguous = true;
            }
            if !s.is_sacked() && !s.is_lost() {
                self.in_flight -= u64::from(n);
            }
            if n < s.size() {
                let front = &mut self.segments[0];
                front.delivered_bytes = front.delivered_bytes.saturating_sub(n as u16);
                front.seq = ack;
                front.len -= n as u16;
                break;
            }
            self.segments.pop_front();
            self.sacked_segments -= usize::from(s.is_sacked());
            sh.mem.release(SEGMENT_CHARGE);
            fin |= s.control.has(TcpFlags::FIN);
        }
        if self.segments.is_empty() && self.segments.capacity() > 64 {
            self.segments = Default::default();
        }
        if after(ack, self.tx_base) {
            let n = (ack.wrapping_sub(self.tx_base) as usize).min(self.tx.len());
            self.tx.consume(&mut sh.mem, n);
            self.tx_base = self.tx_base.wrapping_add(n as u32);
        }
        if fin {
            match self.state {
                TcpState::FinWait1 => self.state = TcpState::FinWait2,
                TcpState::Closing => self.enter_time_wait(sh),
                TcpState::LastAck => self.finish(sh, None),
                _ => {}
            }
        }
        rtt.filter(|_| !ambiguous)
    }

    /// RFC 6298.
    fn update_rtt(&mut self, rtt: Duration) {
        let srtt = match self.srtt {
            None => {
                self.rttvar = rtt / 2;
                rtt
            }
            Some(srtt) => {
                self.rttvar = (3 * self.rttvar + srtt.abs_diff(rtt)) / 4;
                (7 * srtt + rtt) / 8
            }
        };
        self.srtt = Some(srtt);
        self.rto = (srtt + (4 * self.rttvar).max(Duration::from_millis(1))).clamp(MIN_RTO, MAX_RTO);
    }

    /// The path takes only packets of this size.
    pub fn limit_path(&mut self, sh: &mut Shared, mtu: usize) {
        let header = if self.key.local.is_ipv4() { 40 } else { 60 };
        let floor = if self.key.local.is_ipv4() { 68 } else { 1280 };
        let path_mss = mtu.max(floor) - header;
        if path_mss >= self.path_mss {
            return;
        }
        self.path_mss = path_mss;
        self.controller.set_mss(self.mss() as u64);
        self.split_segments(sh);
        self.pump(sh);
    }

    /// Everything in flight may have been too large, so it is sent again in smaller
    /// pieces. It still counts as sent before, so that acknowledgements for either
    /// one are understood.
    fn split_segments(&mut self, sh: &mut Shared) {
        let mss = self.mss() as u32;
        let extra: usize = self.segments.iter().map(|s| (s.len.max(1) as usize - 1) / mss as usize).sum();
        if extra + self.segments.len() > MAX_SEGMENTS || !sh.mem.reserve(extra * SEGMENT_CHARGE) {
            self.send_reset(sh);
            return self.finish(sh, Some(crate::Error::Limit));
        }
        let mut pieces = std::collections::VecDeque::with_capacity(self.segments.len() + extra);
        for i in 0..self.segments.len() {
            if self.segments[i].len == 0 {
                pieces.push_back(self.segments[i]);
                continue;
            }
            self.set_sacked(i, false);
            let whole = &mut self.segments[i];
            whole.flags |= seg_flag::REPAIR | seg_flag::PMTU_REPAIR;
            let whole = *whole;
            self.note_repair(whole.seq);
            for offset in (0..u32::from(whole.len)).step_by(mss as usize) {
                let len = mss.min(u32::from(whole.len) - offset) as u16;
                pieces.push_back(SendSegment {
                    seq: whole.seq.wrapping_add(offset),
                    len,
                    delivered_bytes: whole.delivered_bytes.saturating_sub(offset as u16).min(len),
                    ..whole
                });
            }
        }
        self.segments = pieces;
    }

    /// Whether an error about this sequence number can be true.
    pub fn is_in_flight(&self, seq: u32) -> bool {
        !before(seq, self.snd_una) && before(seq, self.snd_nxt)
    }
}
