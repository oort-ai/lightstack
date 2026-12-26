use std::time::{Duration, Instant};

use super::{Conn, HEADER, MAX_SEGMENTS, SEGMENT_CHARGE, SendSegment, TIMESTAMPS_LEN, TcpState, seg_flag};
use crate::congestion::{MAX_BURST_PACKETS, PACING_QUANTUM, Sent};
use crate::recovery::Cause;
use crate::shared::Shared;
use crate::wire::tcp::{OptionWriter, after, before};
use crate::wire::{SackBlock, TCP, TcpFlags, partial_checksum, put16, put32, transport_checksum};

/// About how much of a packet is not data.
const HEADERS: usize = 40;

/// What goes into a packet.
struct Content {
    seq: u32,
    flags: TcpFlags,
    /// Which part of the data in `tx`.
    offset: usize,
    len: usize,
    /// Set if the device has to split this into segments.
    gso_size: usize,
}

impl Conn {
    pub(super) fn receive_window(&self) -> u32 {
        let free = self.receive_limit.saturating_sub(self.rx.len()) as u32;
        // What was offered stays offered.
        free.max(self.rcv_adv.wrapping_sub(self.rcv_nxt).min(i32::MAX as u32))
    }

    /// The window as the header can say it.
    fn offered_window(&self) -> u32 {
        (self.receive_window() >> self.own_scale).min(65_535) << self.own_scale
    }

    /// RFC 9293, section 3.8.6.2.2: small updates are not worth a packet. An update at
    /// least doubles what the peer can send, so that emptying a full buffer needs
    /// only a few.
    pub(super) fn window_update_due(&self) -> bool {
        if self.recv_fin || self.handshaking() || matches!(self.state, TcpState::Closed | TcpState::TimeWait)
        {
            return false;
        }
        let remaining = self.rcv_adv.wrapping_sub(self.rcv_nxt);
        let limit = (self.receive_limit as u32).min(65_535 << self.own_scale);
        let offer = self.offered_window();
        remaining < limit / 2 && offer >= (self.path_mss as u32).min(limit / 2) && offer >= 2 * remaining
    }

    fn write_options(&self, sh: &Shared, content: &Content) -> OptionWriter {
        let mut w = OptionWriter::new();
        if content.flags.has(TcpFlags::RST) {
            return w;
        }
        if content.flags.has(TcpFlags::SYN) {
            // An answer has only options that the peer has offered.
            let first = self.state == TcpState::SynSent;
            let mss = (self.path_mss as u16).to_be_bytes();
            w.put(&[2, 4, mss[0], mss[1]]);
            let sack = first || self.sack;
            let timestamps = if first { sh.config.timestamps } else { self.timestamps };
            if timestamps {
                w.put(if sack { &[4, 2, 8, 10] } else { &[1, 1, 8, 10] });
                w.put(&sh.timestamp().to_be_bytes());
                w.put(&self.ts_recent.to_be_bytes());
            } else if sack {
                w.put(&[4, 2, 1, 1]);
            }
            if first || self.peer_scale.is_some() {
                w.put(&[1, 3, 3, self.own_scale]);
            }
            return w;
        }
        if self.timestamps {
            w.timestamps(sh.timestamp(), self.ts_recent);
        }
        // They are not worth making the segment smaller. The next one has them.
        let segment = if content.gso_size > 0 { content.gso_size } else { content.len };
        let room = self.path_mss.saturating_sub(segment + w.len()).min(40 - w.len());
        if self.sack && room >= 12 && (!self.early.is_empty() || self.dsack.is_some()) {
            let mut blocks = [SackBlock::default(); 4];
            let count = self.sack_blocks(&mut blocks[..((room - 4) / 8).min(4)]);
            w.sack(&blocks[..count]);
        }
        w
    }

    /// Fills `blocks`, first a duplicate, then what came last, then the rest.
    fn sack_blocks(&self, blocks: &mut [SackBlock]) -> usize {
        let mut count = 0;
        let first = usize::from(self.dsack.is_some());
        if let Some(dsack) = self.dsack {
            blocks[0] = dsack;
            count = 1;
        }
        let recent = self.sack_recent[..self.sack_recent_count].iter().filter_map(|&seq| {
            self.early.iter().find(|block| !before(seq, block.start) && before(seq, block.end))
        });
        for &block in recent.chain(&self.early) {
            if count == blocks.len() {
                break;
            }
            if !blocks[first..count].contains(&block) {
                blocks[count] = block;
                count += 1;
            }
        }
        count
    }

    /// Sends a packet, or notes that there is no room for it.
    fn output(&mut self, sh: &mut Shared, content: Content) -> bool {
        let options = self.write_options(sh, &content);
        let options = options.as_slice();
        let (local, remote) = (self.key.local, self.key.remote);
        let len = HEADER + options.len() + content.len;
        let Ok(mut packet) = sh.packet(local.ip(), remote.ip(), TCP, len) else {
            self.output_waiting = true;
            return false;
        };
        let mut flags = content.flags;
        let syn = flags.has(TcpFlags::SYN);
        let window = if syn { self.receive_window().min(65_535) } else { self.offered_window() };
        let b = packet.transport();
        b[..HEADER].fill(0);
        put16(b, 0, local.port());
        put16(b, 2, remote.port());
        put32(b, 4, content.seq);
        if self.state != TcpState::SynSent {
            flags = flags | TcpFlags::ACK;
            put32(b, 8, self.rcv_nxt);
        }
        b[12] = ((HEADER + options.len()) as u8 / 4) << 4;
        b[13] = flags.0;
        put16(b, 14, if syn { window } else { window >> self.own_scale } as u16);
        b[HEADER..HEADER + options.len()].copy_from_slice(options);
        self.tx.copy_out(content.offset, &mut b[HEADER + options.len()..]);
        if content.gso_size > 0 {
            put16(b, 16, partial_checksum(local.ip(), remote.ip(), TCP, len));
            packet.gso_size = content.gso_size;
        } else if sh.config.transport_checksums {
            let sum = transport_checksum(local.ip(), remote.ip(), TCP, b);
            put16(b, 16, sum);
        }
        if sh.send(packet).is_err() {
            self.output_waiting = true;
            return false;
        }
        if flags.has(TcpFlags::ACK) {
            let edge = self.rcv_nxt.wrapping_add(window);
            if !syn && after(edge, self.rcv_adv) {
                self.rcv_adv = edge;
            }
            let timestamps = if self.timestamps { TIMESTAMPS_LEN } else { 0 };
            if !syn && options.len() > timestamps {
                self.dsack = None;
            }
            self.last_ack_sent = self.rcv_nxt;
            self.ack_pending = 0;
            self.ack_at = None;
        }
        true
    }

    fn output_empty(&mut self, sh: &mut Shared, seq: u32, flags: TcpFlags) -> bool {
        self.output(sh, Content { seq, flags, offset: 0, len: 0, gso_size: 0 })
    }

    pub(super) fn send_ack(&mut self, sh: &mut Shared) {
        if self.output_waiting || !self.output_empty(sh, self.snd_nxt, TcpFlags::ACK) {
            // It is sent as soon as there is room.
            self.ack_pending = self.ack_pending.max(1);
            self.ack_at = None;
        }
    }

    /// RFC 5961: asks the peer to prove what it says. If both sides did that at any
    /// rate, they could keep each other busy.
    pub(super) fn send_challenge(&mut self, sh: &mut Shared) {
        if self.challenged_at.is_none_or(|at| sh.now >= at + Duration::from_millis(100)) {
            self.challenged_at = Some(sh.now);
            self.send_ack(sh);
        }
    }

    pub(super) fn send_reset(&mut self, sh: &mut Shared) {
        // Without a SYN from this side, there is no sequence number yet.
        let seq = if self.state == TcpState::Pending { 0 } else { self.snd_nxt };
        if self.output_empty(sh, seq, TcpFlags::RST) {
            sh.stats.resets_sent += 1;
        }
    }

    /// Asks for an acknowledgement, with a sequence number that the peer has already.
    pub(super) fn send_probe(&mut self, sh: &mut Shared) {
        self.output_empty(sh, self.snd_una.wrapping_sub(1), TcpFlags::ACK);
    }

    pub(super) fn set_sacked(&mut self, i: usize, sacked: bool) {
        let s = &mut self.segments[i];
        if s.is_sacked() == sacked {
            return;
        }
        if !s.is_lost() {
            let size = u64::from(s.size());
            if sacked {
                self.in_flight -= size;
            } else {
                self.in_flight += size;
            }
        }
        s.set_flag(seg_flag::SACKED, sacked);
        if sacked {
            s.flags &= !(seg_flag::LOST | seg_flag::REPAIR);
            self.sacked_segments += 1;
        } else {
            self.sacked_segments -= 1;
        }
    }

    /// Sends a segment again.
    pub(super) fn resend(&mut self, sh: &mut Shared, i: usize) -> bool {
        let s = self.segments[i];
        let offset = if s.len > 0 { s.seq.wrapping_sub(self.tx_base) as usize } else { 0 };
        let flags = if s.control.0 != 0 { s.control } else { self.data_flags(s.end()) };
        let sent = self.output(sh, Content { seq: s.seq, flags, offset, len: s.len as usize, gso_size: 0 });
        if sent {
            self.note_sent(sh, i);
        }
        sent
    }

    fn data_flags(&self, end: u32) -> TcpFlags {
        if end == self.data_end() { TcpFlags::ACK | TcpFlags::PSH } else { TcpFlags::ACK }
    }

    /// Sends something for the first time. More than `mss` bytes are for the device
    /// to split.
    pub(super) fn send_new(&mut self, sh: &mut Shared, len: usize, mss: usize, control: TcpFlags) -> bool {
        let count = len.div_ceil(mss).max(1);
        if !sh.mem.reserve(count * SEGMENT_CHARGE) {
            self.output_waiting = true;
            return false;
        }
        let seq = self.snd_nxt;
        let offset = if len > 0 { seq.wrapping_sub(self.tx_base) as usize } else { 0 };
        let flags = if control.0 != 0 { control } else { self.data_flags(seq.wrapping_add(len as u32)) };
        let gso_size = if count > 1 { mss } else { 0 };
        if !self.output(sh, Content { seq, flags, offset, len, gso_size }) {
            sh.mem.release(count * SEGMENT_CHARGE);
            return false;
        }
        let now_ns = sh.now_ns();
        for part in 0..count {
            self.segments.push_back(SendSegment {
                sent_ns: now_ns,
                delivered: 0,
                delivered_at_ns: now_ns,
                first_flight_ns: now_ns,
                lost_before: 0,
                seq: self.snd_nxt,
                retransmit_end: 0,
                tx_in_flight: 0,
                len: (len - part * mss).min(mss) as u16,
                delivered_bytes: 0,
                transmissions: 0,
                control,
                flags: 0,
            });
            self.note_sent(sh, self.segments.len() - 1);
        }
        self.fin_sent |= control.has(TcpFlags::FIN);
        true
    }

    /// Updates everything that depends on what was sent, and when.
    fn note_sent(&mut self, sh: &mut Shared, i: usize) {
        let now = sh.now;
        let now_ns = sh.now_ns();
        let send_end = self.send_end();
        let s = &mut self.segments[i];
        let (size, first) = (u64::from(s.size()), s.transmissions == 0);
        // Whether this adds to what is in flight.
        let adds = first || s.is_lost() && !s.is_sacked();
        let idle = first && self.snd_una == self.snd_nxt;
        if idle {
            (self.first_flight, self.delivered_at) = (now, now);
        }
        let window = self.controller.window();
        let starved = first
            && s.len > 0
            && !self.write_blocked
            && s.end() == send_end
            && self.in_flight + size <= window;
        if starved || self.controller.limits_rate() {
            // Until this was delivered, the rate says little about the path.
            let delivered_seq = self.iss.wrapping_add(self.delivered as u32);
            let outstanding = u64::from(send_end.wrapping_sub(delivered_seq));
            let pending = self.in_flight + if first { size } else { 0 };
            self.app_limited_until = (self.delivered + pending.min(outstanding)).max(1);
        }
        let app_limited = self.app_limited_until > 0;
        s.set_flag(seg_flag::APP_LIMITED, app_limited);
        s.delivered = self.delivered;
        s.delivered_at_ns = sh.offset_ns(self.delivered_at);
        s.first_flight_ns = sh.offset_ns(self.first_flight);
        s.lost_before = self.lost;
        let tx_in_flight = self.in_flight + if adds { size } else { 0 };
        s.tx_in_flight = tx_in_flight.min(u32::MAX as u64) as u32;
        self.controller.on_sent(&Sent {
            now,
            bytes: size,
            bytes_in_flight: self.in_flight,
            delivered: self.delivered,
            app_limited,
            idle_restart: idle,
            retransmission: !first,
        });
        if adds {
            self.in_flight += size;
        }
        s.flags &= !(seg_flag::LOST | seg_flag::REPAIR);
        s.sent_ns = now_ns;
        s.transmissions = s.transmissions.saturating_add(1);
        if first {
            self.snd_nxt = s.end();
        } else {
            s.retransmit_end = self.snd_nxt;
            self.retransmissions += 1;
            sh.stats.retransmissions += 1;
        }
        if self.watched {
            let description = s.describe(sh.epoch);
            self.detector.on_sent(&description, self.snd_nxt, false);
        }
        // The window need not be a multiple of the segment size.
        let unsent = u64::from(send_end.wrapping_sub(self.snd_nxt));
        if unsent > 0 && self.in_flight + unsent.min(self.mss() as u64) > window {
            self.window_limited = true;
        }
        if let Some(rate) = self.controller.pacing_rate() {
            self.pace_at = Some(pace(now, self.pace_at, size, rate));
        }
        if self.rto_at.is_none() {
            self.rto_at = Some(now + self.rto);
        }
    }

    /// Sends as much as it can when the device takes more.
    pub fn take_turn(&mut self, sh: &mut Shared) {
        if self.turn.take().is_some() {
            self.pump(sh);
        }
    }

    /// Sends what the windows, the pace and the other connections allow.
    pub(super) fn pump(&mut self, sh: &mut Shared) {
        self.send_at = None;
        if self.output_waiting
            || self.turn.is_some()
            || matches!(self.state, TcpState::Closed | TcpState::TimeWait | TcpState::Pending)
        {
            return;
        }
        if self.handshaking() {
            if self.snd_nxt == self.iss {
                self.send_new(sh, 0, 1, TcpFlags::SYN);
            }
            return;
        }
        let now = sh.now;
        let mut budget = MAX_BURST_PACKETS;
        // The first packet can always go, so that every turn is worth something.
        let allowance = sh.out.allowance();
        let mut used = 0;
        loop {
            if let Some(i) = self.next_repair() {
                let s = &self.segments[i];
                // The replacement of a segment that was too large takes no more room.
                if s.is_lost() && self.in_flight + u64::from(s.size()) > self.controller.window() {
                    break;
                }
                if budget == 0 || self.pace_at.is_some_and(|at| at > now) {
                    self.send_at = Some(self.pace_at.map_or(now, |at| at.max(now)));
                    break;
                }
                let size = s.len as usize + HEADERS;
                if allowance < used + size && (allowance == 0 || used > 0) {
                    self.turn = Some(size.max(self.sendable()));
                    break;
                }
                if !self.resend(sh, i) {
                    break;
                }
                budget -= 1;
                used += size;
                continue;
            }
            let Some((len, control)) = self.next_new(sh, budget) else { break };
            if budget == 0 || self.pace_at.is_some_and(|at| at > now) {
                self.send_at = Some(self.pace_at.map_or(now, |at| at.max(now)));
                break;
            }
            if allowance < used + len + HEADERS && (allowance == 0 || used > 0) {
                self.turn = Some(self.sendable().max(len + HEADERS));
                break;
            }
            used += len + HEADERS;
            let mss = self.mss();
            if !self.send_new(sh, len, mss, control) {
                break;
            }
            budget -= len.div_ceil(mss).max(1);
        }
        if self.peer_window > 0 {
            self.persist_at = None;
        } else if self.persist_at.is_none() && self.snd_una != self.send_end() {
            self.persist_at = Some(now + self.rto);
        }
        if budget < MAX_BURST_PACKETS && self.detect_loss(sh, Cause::Transmit, 0, false, None, false) {
            self.detector_at = Some(now);
        }
    }

    /// About how many bytes the windows allow now, with headers.
    fn sendable(&self) -> usize {
        let unsent = self.send_end().wrapping_sub(self.snd_nxt);
        let right = self.snd_una.wrapping_add(self.peer_window);
        let room = if before(self.snd_nxt, right) { right.wrapping_sub(self.snd_nxt) } else { 0 };
        let window = self.controller.window().saturating_sub(self.in_flight);
        let bytes = usize::try_from(window).unwrap_or(usize::MAX).min(unsent.min(room) as usize);
        bytes + bytes.div_ceil(self.mss()) * HEADERS
    }

    /// How much of the data that was not sent yet can go into the next packet.
    fn next_new(&self, sh: &Shared, budget: usize) -> Option<(usize, TcpFlags)> {
        if self.fin_sent || self.segments.len() >= MAX_SEGMENTS {
            return None;
        }
        let unsent = self.data_end().wrapping_sub(self.snd_nxt) as usize;
        if unsent == 0 && !self.write_closed {
            return None;
        }
        let right = self.snd_una.wrapping_add(self.peer_window);
        let window = self.controller.window();
        if !before(self.snd_nxt, right) || self.in_flight >= window {
            return None;
        }
        if unsent == 0 {
            return Some((0, TcpFlags::FIN));
        }
        let available = u64::from(right.wrapping_sub(self.snd_nxt)).min(window - self.in_flight);
        let available = usize::try_from(available).unwrap_or(usize::MAX);
        let mss = self.mss();
        if available < unsent.min(mss) {
            // Smaller pieces would only be worse for everybody, unless nothing
            // else will open the window.
            return (self.in_flight == 0).then_some((available, TcpFlags::default()));
        }
        let ip = if self.key.local.is_ipv4() { 20 } else { 40 };
        if sh.config.gso_max_size == 0 || budget < 2 || unsent <= mss {
            return Some((unsent.min(mss), TcpFlags::default()));
        }
        // All but the last segment must be full.
        let mut limit = (sh.config.gso_max_size - ip - 60).min(available).min(budget * mss);
        limit = limit.min((MAX_SEGMENTS - self.segments.len()) * mss);
        if let Some(rate) = self.controller.pacing_rate() {
            limit = limit.min((rate as f64 * PACING_QUANTUM.as_secs_f64()) as usize);
        }
        Some((if unsent <= limit { unsent } else { (limit / mss * mss).max(mss) }, TcpFlags::default()))
    }

    /// The next segment to be sent again.
    fn next_repair(&mut self) -> Option<usize> {
        let from = self.repair_from?;
        let start = self.segments.partition_point(|s| before(s.seq, from));
        let next = (start..self.segments.len())
            .find(|&i| self.segments[i].is_lost() || self.segments[i].is_repair());
        self.repair_from = next.map(|i| self.segments[i].seq);
        next
    }

    pub(super) fn note_repair(&mut self, seq: u32) {
        if self.repair_from.is_none_or(|from| before(seq, from)) {
            self.repair_from = Some(seq);
        }
    }
}

/// When the next packet may be sent. A timer that runs late does not cost any
/// bandwidth, but time without anything to send gives at most a small credit.
fn pace(now: Instant, previous: Option<Instant>, bytes: u64, rate: u64) -> Instant {
    let spacing = Duration::from_secs_f64((bytes as f64 / rate as f64).min(60.0));
    let base = previous.map_or(now, |at| at.max(now.checked_sub(PACING_QUANTUM).unwrap_or(now)));
    base + spacing.max(Duration::from_nanos(1))
}
