use super::{Conn, EARLY_CHARGE, MAX_EARLY, TcpState, event};
use crate::memory::HEADROOM;
use crate::shared::Shared;
use crate::wire::SackBlock;
use crate::wire::tcp::{after, before};

impl Conn {
    /// Takes data, which can be a duplicate, out of order, or in part both.
    pub(super) fn receive(&mut self, sh: &mut Shared, first: u32, mut data: &[u8], fin: bool) {
        if self.recv_fin {
            return self.send_ack(sh);
        }
        if self.sack && !data.is_empty() {
            self.note_duplicate(first, data.len());
        }
        let mut seq = first;
        let fin_seq = first.wrapping_add(data.len() as u32);
        if before(seq, self.rcv_nxt) {
            let known = (self.rcv_nxt.wrapping_sub(seq) as usize).min(data.len());
            data = &data[known..];
            seq = seq.wrapping_add(known as u32);
        }
        let room = if before(seq, self.rcv_adv) { self.rcv_adv.wrapping_sub(seq) as usize } else { 0 };
        data = &data[..data.len().min(room)];
        let fin_fits =
            fin_seq == self.rcv_nxt || !before(fin_seq, self.rcv_nxt) && before(fin_seq, self.rcv_adv);
        if fin && fin_fits {
            self.fin_at.get_or_insert(fin_seq);
        }
        if let Some(at) = self.fin_at {
            // There is nothing after the end.
            let left = if before(seq, at) { at.wrapping_sub(seq) as usize } else { 0 };
            data = &data[..data.len().min(left)];
        }

        let old = self.rcv_nxt;
        let complete = data.is_empty() || self.store(sh, seq, data);
        if self.fin_at == Some(self.rcv_nxt) {
            self.recv_fin = true;
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            self.drop_early(&mut sh.mem);
            match self.state {
                TcpState::Established => self.state = TcpState::CloseWait,
                TcpState::FinWait1 => self.state = TcpState::Closing,
                TcpState::FinWait2 => self.enter_time_wait(sh),
                _ => {}
            }
        }
        let progress = self.rcv_nxt != old;
        if progress && !self.read_closed {
            self.events |= event::READABLE;
        }
        if self.early.is_empty() {
            self.sack_recent_count = 0;
        }
        // One packet can hold several segments that the device has put together.
        self.ack_pending += data.len().div_ceil(self.mss()).max(1);
        if fin
            || first != seq
            || !progress
            || !complete
            || !self.early.is_empty()
            || self.ack_pending >= 2
            || self.receive_window() == 0
            || sh.config.delayed_ack.is_zero()
        {
            self.send_ack(sh);
        } else if self.ack_at.is_none() {
            self.ack_at = Some(sh.now + sh.config.delayed_ack);
        }
    }

    /// Remembers to report data that arrived again, RFC 2883.
    pub(super) fn note_duplicate(&mut self, seq: u32, len: usize) {
        let end = seq.wrapping_add(len as u32);
        if before(seq, self.rcv_nxt) {
            let end = if after(end, self.rcv_nxt) { self.rcv_nxt } else { end };
            self.dsack = Some(SackBlock { start: seq, end });
            return;
        }
        for block in &self.early {
            let start = if before(seq, block.start) { block.start } else { seq };
            let end = if after(end, block.end) { block.end } else { end };
            if before(start, end) {
                self.dsack = Some(SackBlock { start, end });
                return;
            }
        }
    }

    /// Reports are made in the order in which the data came, RFC 2018.
    fn note_recent(&mut self, seq: u32) {
        let recent = &mut self.sack_recent;
        let known = recent[..self.sack_recent_count].iter().position(|&s| s == seq);
        if known.is_none() {
            self.sack_recent_count = (self.sack_recent_count + 1).min(recent.len());
        }
        let last = known.unwrap_or(self.sack_recent_count - 1);
        recent.copy_within(..last, 1);
        recent[0] = seq;
    }

    /// Keeps data that is new, at least in part, and returns whether there was room for
    /// everything.
    fn store(&mut self, sh: &mut Shared, seq: u32, data: &[u8]) -> bool {
        let offset = seq.wrapping_sub(self.rcv_nxt) as usize;
        let mut len = data.len();
        if !self.read_closed {
            let limit = self.receive_limit.max(self.rx.len());
            let room = self.rx.reserve(&mut sh.mem, offset + len, limit, HEADROOM);
            len = len.min(room.saturating_sub(offset));
        }
        if len > 0 && (offset > 0 || !self.early.is_empty()) && !self.note_early(sh, seq, len) {
            len = 0;
        }
        if len < data.len() {
            sh.stats.overload_drops += 1;
        }
        if len == 0 {
            self.rx.trim(&mut sh.mem);
            return false;
        }
        if !self.read_closed {
            self.rx.write(offset, &data[..len]);
        }
        let mut next = if offset == 0 { len } else { 0 };
        if let Some(first) = self.early.first()
            && first.start == self.rcv_nxt
        {
            next = first.end.wrapping_sub(first.start) as usize;
            self.early.remove(0);
            if self.early.is_empty() {
                self.early = Vec::new();
                sh.mem.release(EARLY_CHARGE);
            }
        }
        if !self.read_closed {
            self.rx.advance(next);
        }
        self.rcv_nxt = self.rcv_nxt.wrapping_add(next as u32);
        if offset > 0 {
            self.note_recent(seq);
        }
        len == data.len()
    }

    /// Adds data to the list of what is there already. Returns whether this was possible.
    fn note_early(&mut self, sh: &mut Shared, seq: u32, len: usize) -> bool {
        let mut block = SackBlock { start: seq, end: seq.wrapping_add(len as u32) };
        // Those that it overlaps or touches become one with it.
        let from = self.early.partition_point(|b| before(b.end, block.start));
        let to = self.early.partition_point(|b| !after(b.start, block.end));
        if from == to {
            // The one that fills the first hole goes away at once.
            if self.early.len() >= MAX_EARLY && seq != self.rcv_nxt {
                return false;
            }
            if self.early.is_empty() && !sh.mem.reserve(EARLY_CHARGE) {
                return false;
            }
            self.early.insert(from, block);
            return true;
        }
        let (first, last) = (self.early[from], self.early[to - 1]);
        if before(first.start, block.start) {
            block.start = first.start;
        }
        if after(last.end, block.end) {
            block.end = last.end;
        }
        self.early[from] = block;
        self.early.drain(from + 1..to);
        true
    }
}
