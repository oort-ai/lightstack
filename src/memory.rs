//! Accounting of memory, reuse of buffers, and the buffers of connections.

use std::time::{Duration, Instant};

/// What a buffer costs besides its bytes.
const BUFFER_CHARGE: usize = 80;
const SMALLEST: usize = 256;
/// The powers of two from 256 bytes to 8 MiB.
const CLASSES: usize = 16;
const MAX_CACHED: usize = 4096;
/// Unused buffers are kept for this long, up to twice.
const IDLE: Duration = Duration::from_secs(2);

/// What data that waits for the application, or for the peer, leaves unused, so
/// that there is memory for the packets with it, and the acknowledgements that free it.
pub(crate) const HEADROOM: usize = 128 << 10;

/// The memory of a stack. Everything of a size that others can influence is
/// reserved here, including the buffers that are kept for later.
pub(crate) struct Memory {
    used: usize,
    limit: usize,
    /// Buffers that nobody uses. They are part of `used`.
    pool: [Vec<Vec<u8>>; CLASSES],
    cached: usize,
    cache_limit: usize,
    active: bool,
    expires: Option<Instant>,
}

fn class(size: usize) -> Option<usize> {
    let class = size.max(SMALLEST).next_power_of_two().trailing_zeros() - SMALLEST.trailing_zeros();
    Some(class as usize).filter(|&c| c < CLASSES)
}

fn rounded(size: usize) -> usize {
    if class(size).is_some() { size.max(SMALLEST).next_power_of_two() } else { size }
}

impl Memory {
    pub fn new(limit: usize) -> Self {
        Memory {
            used: 0,
            limit,
            pool: Default::default(),
            cached: 0,
            cache_limit: (limit / 8).min(10 << 20),
            active: false,
            expires: None,
        }
    }

    pub fn used(&self) -> usize {
        self.used
    }

    pub fn cached(&self) -> usize {
        self.cached
    }

    /// Whether `n` more bytes are available. Buffers that nobody uses do not count.
    pub fn fits(&self, n: usize) -> bool {
        self.used - self.cached + n <= self.limit
    }

    /// Whether it is fine to keep more than necessary.
    pub fn is_plentiful(&self) -> bool {
        self.fits(self.limit / 2)
    }

    /// Whether [`alloc`](Self::alloc) would succeed.
    pub fn can_alloc(&self, size: usize) -> bool {
        self.fits(rounded(size) + BUFFER_CHARGE)
    }

    #[must_use]
    pub fn reserve(&mut self, n: usize) -> bool {
        if !self.fits(n) {
            return false;
        }
        if self.used + n > self.limit {
            // Large ones first.
            for class in self.pool.iter_mut().rev() {
                while self.used + n > self.limit {
                    let Some(b) = class.pop() else { break };
                    self.cached -= b.len() + BUFFER_CHARGE;
                    self.used -= b.len() + BUFFER_CHARGE;
                }
            }
        }
        self.used += n;
        true
    }

    pub fn release(&mut self, n: usize) {
        debug_assert!(n <= self.used - self.cached);
        self.used -= n;
    }

    /// A buffer of at least `size` bytes, which may have old contents, if this
    /// leaves `headroom` bytes unused.
    pub fn alloc(&mut self, size: usize, headroom: usize) -> Option<Vec<u8>> {
        let size = rounded(size);
        if !self.fits(size + BUFFER_CHARGE + headroom) {
            return None;
        }
        if let Some(b) = class(size).and_then(|c| self.pool[c].pop()) {
            self.active = true;
            self.cached -= b.len() + BUFFER_CHARGE;
            return Some(b);
        }
        self.reserve(size + BUFFER_CHARGE).then(|| vec![0; size])
    }

    /// Like [`alloc`](Self::alloc), but of exactly this size.
    fn alloc_exact(&mut self, size: usize, headroom: usize) -> Option<Vec<u8>> {
        if rounded(size) == size {
            return self.alloc(size, headroom);
        }
        (self.fits(size + BUFFER_CHARGE + headroom) && self.reserve(size + BUFFER_CHARGE))
            .then(|| vec![0; size])
    }

    /// Takes back a buffer from [`alloc`](Self::alloc).
    pub fn free(&mut self, b: Vec<u8>) {
        let cost = b.len() + BUFFER_CHARGE;
        debug_assert!(cost <= self.used - self.cached);
        if let Some(class) = class(b.len())
            && b.len().is_power_of_two()
            && b.len() >= SMALLEST
            && self.cached + cost <= self.cache_limit
            && self.pool[class].len() < MAX_CACHED
        {
            self.cached += cost;
            self.active = true;
            self.pool[class].push(b);
        } else {
            self.used -= cost;
        }
    }

    /// Stops counting a buffer, which somebody else owns from now on.
    pub fn forget(&mut self, len: usize) {
        self.release(len + BUFFER_CHARGE);
    }

    /// Takes a buffer that is not counted, if there is use for it.
    pub fn adopt(&mut self, b: Vec<u8>) {
        if class(b.len()).is_some() && b.len().is_power_of_two() && self.reserve(b.len() + BUFFER_CHARGE) {
            self.free(b);
        }
    }

    /// When buffers that nobody uses should be freed.
    pub fn deadline(&mut self, now: Instant) -> Option<Instant> {
        if self.cached == 0 {
            self.expires = None;
        } else if self.expires.is_none() {
            self.expires = Some(now + IDLE);
        }
        self.expires
    }

    pub fn expire(&mut self, now: Instant) {
        if self.expires.is_none_or(|at| now < at) {
            return;
        }
        if std::mem::take(&mut self.active) {
            self.expires = Some(now + IDLE);
            return;
        }
        self.expires = None;
        self.pool = Default::default();
        self.used -= std::mem::take(&mut self.cached);
    }
}

/// A queue of bytes, in one piece of memory that grows and shrinks.
///
/// Behind its end, there can be data that came too early, with holes in between.
#[derive(Default)]
pub(crate) struct Ring {
    buf: Vec<u8>,
    head: usize,
    len: usize,
    /// How far such data reaches behind the end.
    beyond: usize,
    /// The most that was in it lately, and before that. It does not become smaller than
    /// this, and has this size from the start after it was empty: otherwise, most of
    /// the time goes into copies.
    peak: usize,
    last_peak: usize,
    /// How much was removed since `peak` was begun.
    passed: usize,
}

impl Ring {
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[cfg(test)]
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Makes room for up to `additional` bytes, and returns for how many there is.
    /// It never keeps more than `max` bytes.
    pub fn reserve(&mut self, mem: &mut Memory, additional: usize, max: usize, headroom: usize) -> usize {
        let needed = (self.len + additional).min(max);
        if needed > self.buf.len() {
            // Growing by powers of two keeps the number of copies small.
            let expected = if self.buf.is_empty() { self.last_peak } else { 0 };
            let size = needed.max(1024).next_power_of_two().min(max);
            for size in [size.max(expected.next_power_of_two().min(max)), size, needed] {
                if let Some(buf) = mem.alloc_exact(size, headroom) {
                    self.move_to(mem, buf);
                    break;
                }
            }
        }
        (self.buf.len().min(max).saturating_sub(self.len)).min(additional)
    }

    fn move_to(&mut self, mem: &mut Memory, mut buf: Vec<u8>) {
        let used = self.len + self.beyond;
        self.read_at(0, &mut buf[..used]);
        let old = std::mem::replace(&mut self.buf, buf);
        self.head = 0;
        if !old.is_empty() {
            mem.free(old);
        }
    }

    fn position(&self, offset: usize) -> usize {
        let at = self.head + offset;
        if at >= self.buf.len() { at - self.buf.len() } else { at }
    }

    /// Appends `data`, for which there must be room.
    pub fn push(&mut self, data: &[u8]) {
        self.write(0, data);
        self.advance(data.len());
    }

    /// Stores data that begins `offset` bytes behind the end, where there must be room.
    /// It becomes a part of the queue with [`advance`](Self::advance).
    pub fn write(&mut self, offset: usize, data: &[u8]) {
        assert!(offset + data.len() <= self.buf.len() - self.len);
        if data.is_empty() {
            return;
        }
        let at = self.position(self.len + offset);
        let first = data.len().min(self.buf.len() - at);
        self.buf[at..at + first].copy_from_slice(&data[..first]);
        self.buf[..data.len() - first].copy_from_slice(&data[first..]);
        self.beyond = self.beyond.max(offset + data.len());
    }

    /// Room for more, in one piece. [`advance`](Self::advance) tells how much was used.
    pub fn spare(&mut self, max: usize) -> &mut [u8] {
        if self.buf.is_empty() {
            return &mut [];
        }
        let free = self.buf.len().min(max).saturating_sub(self.len);
        let at = self.position(self.len);
        let end = self.buf.len().min(at + free);
        &mut self.buf[at..end]
    }

    pub fn advance(&mut self, n: usize) {
        assert!(n <= self.buf.len() - self.len);
        self.len += n;
        self.peak = self.peak.max(self.len);
        self.beyond = self.beyond.saturating_sub(n);
    }

    /// What is in the queue.
    pub fn as_slices(&self) -> (&[u8], &[u8]) {
        let first = self.len.min(self.buf.len() - self.head);
        (&self.buf[self.head..self.head + first], &self.buf[..self.len - first])
    }

    /// Fills `out` with what is in the queue from `offset` on.
    pub fn copy_out(&self, offset: usize, out: &mut [u8]) {
        assert!(offset + out.len() <= self.len);
        self.read_at(offset, out);
    }

    fn read_at(&self, offset: usize, out: &mut [u8]) {
        if out.is_empty() {
            return;
        }
        let at = self.position(offset);
        let first = out.len().min(self.buf.len() - at);
        let (a, b) = out.split_at_mut(first);
        a.copy_from_slice(&self.buf[at..at + first]);
        b.copy_from_slice(&self.buf[..b.len()]);
    }

    /// Removes the first `n` bytes. Memory that is no longer needed is given back.
    pub fn consume(&mut self, mem: &mut Memory, n: usize) {
        assert!(n <= self.len);
        self.len -= n;
        self.trim(mem);
        if self.buf.is_empty() {
            return;
        }
        self.head = self.position(n);
        // This also ends if the queue is never empty.
        self.passed += n;
        if self.passed >= 2 * self.buf.len() {
            self.last_peak = std::mem::replace(&mut self.peak, self.len);
            self.passed = 0;
        }
        let size = self.buf.len().next_power_of_two() / 2;
        if size >= 16 << 10
            && self.len + self.beyond <= size / 2
            && (size >= self.peak.max(self.last_peak) || !mem.is_plentiful())
            && let Some(buf) = mem.alloc_exact(size, 0)
        {
            self.move_to(mem, buf);
        }
    }

    /// Gives back the memory if nothing is in it.
    pub fn trim(&mut self, mem: &mut Memory) {
        if self.len + self.beyond == 0 {
            self.clear(mem);
        }
    }

    /// Forgets what is behind the end.
    pub fn discard_beyond(&mut self, mem: &mut Memory) {
        self.beyond = 0;
        self.trim(mem);
    }

    pub fn clear(&mut self, mem: &mut Memory) {
        let old = std::mem::take(&mut self.buf);
        if !old.is_empty() {
            mem.free(old);
        }
        (self.head, self.len, self.beyond, self.passed) = (0, 0, 0, 0);
        if self.peak > 0 {
            self.last_peak = std::mem::take(&mut self.peak);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn counts_and_evicts() {
        let mut mem = Memory::new(1 << 20);
        let b = mem.alloc(1000, 0).unwrap();
        assert_eq!((b.len(), mem.used()), (1024, 1024 + BUFFER_CHARGE));
        mem.free(b);
        assert_eq!((mem.used(), mem.cached()), (1024 + BUFFER_CHARGE, 1024 + BUFFER_CHARGE));
        // What is only cached does not stand in the way.
        assert!(mem.reserve(1 << 20) && mem.cached() == 0);
        assert!(!mem.reserve(1) && !mem.can_alloc(1) && mem.alloc(1, 0).is_none());
        mem.release(1 << 20);
        assert!(mem.alloc(1000, 1 << 20).is_none());
        assert_eq!(mem.used(), 0);
    }

    #[test]
    fn idle_buffers_expire() {
        let mut mem = Memory::new(1 << 20);
        let start = Instant::now();
        let b = mem.alloc(1, 0).unwrap();
        assert_eq!(mem.deadline(start), None);
        mem.free(b);
        assert_eq!(mem.deadline(start), Some(start + IDLE));
        mem.expire(start + IDLE);
        assert!(mem.cached() > 0, "it was just used");
        mem.expire(start + 2 * IDLE);
        assert_eq!((mem.used(), mem.deadline(start)), (0, None));
    }

    #[test]
    fn ring_behaves_like_a_queue() {
        let mut mem = Memory::new(4 << 20);
        let (mut ring, mut model) = (Ring::default(), VecDeque::new());
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = |below: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % below as u64) as usize
        };
        const MAX: usize = 100_000;
        for round in 0..20_000 {
            let n = random(if round % 4000 < 2000 { 3000 } else { 500 });
            let data: Vec<u8> = (0..n).map(|i| (round + i) as u8).collect();
            let room = ring.reserve(&mut mem, n, MAX, 0);
            assert_eq!(room, n.min(MAX - model.len()));
            if round % 3 == 0 {
                let spare = ring.spare(MAX);
                let k = room.min(spare.len());
                spare[..k].copy_from_slice(&data[..k]);
                ring.advance(k);
                model.extend(&data[..k]);
            } else {
                ring.push(&data[..room]);
                model.extend(&data[..room]);
            }
            let offset = random(model.len() + 1);
            let mut out = vec![0; random(model.len() - offset + 1)];
            ring.copy_out(offset, &mut out);
            assert!(out.iter().eq(model.range(offset..offset + out.len())));
            let n = random(if round % 4000 < 2000 { 500 } else { 3000 }).min(model.len());
            ring.consume(&mut mem, n);
            model.drain(..n);
            let (a, b) = ring.as_slices();
            assert!(a.iter().chain(b).eq(model.iter()));
            assert!(ring.capacity() <= MAX);
        }
        ring.clear(&mut mem);
        assert_eq!(mem.used(), mem.cached());
    }

    #[test]
    fn ring_grows_as_far_as_memory_allows() {
        let mut mem = Memory::new(1 << 20);
        let mut ring = Ring::default();
        let n = ring.reserve(&mut mem, 2 << 20, 4 << 20, HEADROOM);
        assert_eq!(n, 0, "it is all or nothing, so callers ask for less");
        assert_eq!(ring.reserve(&mut mem, 700 << 10, 4 << 20, HEADROOM), 700 << 10);
        ring.clear(&mut mem);
        assert_eq!(mem.used(), mem.cached());
    }

    #[test]
    fn rings_remember_their_size() {
        let mut mem = Memory::new(1 << 20);
        let mut ring = Ring::default();
        let mut fill = |ring: &mut Ring, n: usize| {
            for _ in 0..n {
                assert_eq!(ring.reserve(&mut mem, 1000, 100_000, 0), 1000);
                ring.push(&[1; 1000]);
            }
            let capacity = ring.capacity();
            ring.consume(&mut mem, n * 1000);
            assert_eq!(ring.capacity(), 0);
            capacity
        };
        assert_eq!(fill(&mut ring, 1), 1024);
        assert_eq!(fill(&mut ring, 60), 65_536);
        // The next one gets the same at once, and the one after it only what that needed.
        assert_eq!(fill(&mut ring, 1), 65_536);
        assert_eq!(fill(&mut ring, 1), 1024);
    }
}
