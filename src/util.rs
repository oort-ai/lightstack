//! Small containers, timers and random numbers.

use std::collections::HashMap;
use std::hash::{BuildHasher, DefaultHasher, Hash, Hasher, RandomState};
use std::time::{Duration, Instant};

/// A fast, keyed hasher for internal tables. The key comes from [`Secret`], so
/// callers cannot predict collisions without a fixed seed.
#[derive(Clone, Copy)]
pub(crate) struct FastBuildHasher {
    seed: u64,
}

impl FastBuildHasher {
    pub fn new(seed: u64) -> Self {
        FastBuildHasher { seed: seed | 1 }
    }
}

pub(crate) struct FastHasher {
    state: u64,
}

const K: u64 = 0xf135_7aea_2e62_a9c5;

impl FastHasher {
    #[inline]
    fn mix(&mut self, value: u64) {
        self.state = self.state.wrapping_add(value).wrapping_mul(K);
        self.state ^= self.state >> 32;
    }
}

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> FastHasher {
        FastHasher { state: self.seed }
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.state
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let (head, tail) = bytes.split_at(8);
            self.mix(u64::from_ne_bytes(head.try_into().unwrap()));
            bytes = tail;
        }
        if bytes.len() >= 4 {
            let (head, tail) = bytes.split_at(4);
            self.mix(u64::from(u32::from_ne_bytes(head.try_into().unwrap())));
            bytes = tail;
        }
        for &b in bytes {
            self.mix(u64::from(b));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.mix(u64::from(i));
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.mix(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.mix(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.mix(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.mix(i as u64);
    }
}

pub(crate) type FastMap<K, V> = HashMap<K, V, FastBuildHasher>;

const NONE: u32 = u32::MAX;

/// Refers to an entry of a [`Slab`], and not to one that comes later in its place.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Key {
    pub index: u32,
    pub generation: u32,
}

/// Values with stable keys.
pub(crate) struct Slab<T> {
    entries: Vec<(u32, Option<T>)>,
    free: Vec<u32>,
}

impl<T> Slab<T> {
    pub fn new() -> Self {
        Slab { entries: Vec::new(), free: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.entries.len() - self.free.len()
    }

    pub fn insert(&mut self, value: T) -> Key {
        let index = self.free.pop().unwrap_or_else(|| {
            self.entries.push((0, None));
            self.entries.len() as u32 - 1
        });
        let entry = &mut self.entries[index as usize];
        entry.1 = Some(value);
        Key { index, generation: entry.0 }
    }

    pub fn remove(&mut self, key: Key) -> Option<T> {
        let entry = self.entries.get_mut(key.index as usize).filter(|e| e.0 == key.generation)?;
        let value = entry.1.take()?;
        entry.0 = entry.0.wrapping_add(1);
        self.free.push(key.index);
        Some(value)
    }

    pub fn get(&self, key: Key) -> Option<&T> {
        self.entries.get(key.index as usize).filter(|e| e.0 == key.generation)?.1.as_ref()
    }

    pub fn get_mut(&mut self, key: Key) -> Option<&mut T> {
        self.entries.get_mut(key.index as usize).filter(|e| e.0 == key.generation)?.1.as_mut()
    }

    /// The key of the entry that has this index now.
    pub fn key(&self, index: u32) -> Key {
        Key { index, generation: self.entries[index as usize].0 }
    }

    pub fn iter(&self) -> impl Iterator<Item = (Key, &T)> {
        self.entries.iter().enumerate().filter_map(|(index, (generation, value))| {
            Some((Key { index: index as u32, generation: *generation }, value.as_ref()?))
        })
    }
}

/// One deadline for each index, as a heap in which the entries know their place.
#[derive(Default)]
pub(crate) struct Timers {
    heap: Vec<(Instant, u32)>,
    places: Vec<u32>,
}

impl Timers {
    pub fn next(&self) -> Option<Instant> {
        self.heap.first().map(|t| t.0)
    }

    /// The index with the first deadline, if that has passed.
    pub fn expired(&self, now: Instant) -> Option<u32> {
        self.heap.first().filter(|t| t.0 <= now).map(|t| t.1)
    }

    pub fn set(&mut self, index: u32, at: Option<Instant>) {
        if self.places.len() <= index as usize {
            self.places.resize(index as usize + 1, NONE);
        }
        let place = self.places[index as usize];
        match (at, place) {
            (None, NONE) => {}
            (None, _) => {
                let place = place as usize;
                self.heap.swap_remove(place);
                self.places[index as usize] = NONE;
                if place < self.heap.len() {
                    self.settle(place);
                }
            }
            (Some(at), NONE) => {
                self.heap.push((at, index));
                self.settle(self.heap.len() - 1);
            }
            (Some(at), _) => {
                if self.heap[place as usize].0 != at {
                    self.heap[place as usize].0 = at;
                    self.settle(place as usize);
                }
            }
        }
    }

    fn settle(&mut self, mut i: usize) {
        let entry = self.heap[i];
        while i > 0 && entry.0 < self.heap[(i - 1) / 2].0 {
            self.put(i, self.heap[(i - 1) / 2]);
            i = (i - 1) / 2;
        }
        loop {
            let mut child = 2 * i + 1;
            if child + 1 < self.heap.len() && self.heap[child + 1].0 < self.heap[child].0 {
                child += 1;
            }
            if child >= self.heap.len() || self.heap[child].0 >= entry.0 {
                break;
            }
            self.put(i, self.heap[child]);
            i = child;
        }
        self.put(i, entry);
    }

    fn put(&mut self, i: usize, entry: (Instant, u32)) {
        self.heap[i] = entry;
        self.places[entry.1 as usize] = i as u32;
    }
}

/// The earlier one of two deadlines.
pub(crate) fn earliest(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        _ => a.or(b),
    }
}

/// Numbers that others cannot predict, unless there is a seed.
pub(crate) enum Secret {
    Random(RandomState),
    Seeded(u64),
}

impl Secret {
    pub fn new(seed: Option<u64>) -> Self {
        seed.map_or_else(|| Secret::Random(RandomState::new()), Secret::Seeded)
    }

    pub fn hash(&self, value: impl Hash) -> u64 {
        match self {
            Secret::Random(state) => state.hash_one(value),
            Secret::Seeded(seed) => {
                let mut hasher = DefaultHasher::new();
                (seed, value).hash(&mut hasher);
                hasher.finish()
            }
        }
    }
}

/// Tokens that come at a fixed rate and are kept up to a limit.
pub(crate) struct TokenBucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    stamp: Option<Instant>,
}

impl TokenBucket {
    pub fn new(rate: u32, burst: u32) -> Self {
        TokenBucket { rate: rate.into(), burst: burst.into(), tokens: burst.into(), stamp: None }
    }

    pub fn take(&mut self, now: Instant) -> bool {
        let passed = self.stamp.map_or(Duration::ZERO, |at| now.saturating_duration_since(at));
        self.stamp = Some(now);
        self.tokens = self.burst.min(self.tokens + passed.as_secs_f64() * self.rate);
        let ok = self.tokens >= 1.0;
        if ok {
            self.tokens -= 1.0;
        }
        ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn slab_keys_are_not_reused() {
        let mut slab = Slab::new();
        let a = slab.insert(1);
        assert_eq!(slab.remove(a), Some(1));
        let b = slab.insert(2);
        assert_eq!(slab.get(a), None);
        assert_eq!((a.index, slab.remove(a)), (b.index, None));
        assert_eq!((slab.get(b), slab.len(), slab.key(b.index) == b), (Some(&2), 1, true));
    }

    #[test]
    fn timers_match_a_sorted_set() {
        let start = Instant::now();
        let (mut timers, mut model) = (Timers::default(), BTreeSet::new());
        let mut at = [None; 50];
        let mut seed = 1u64;
        for _ in 0..20_000 {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            let index = (seed >> 33) as u32 % 50;
            let new =
                (!(seed >> 40).is_multiple_of(4)).then(|| start + Duration::from_nanos((seed >> 45) % 1000));
            if let Some(old) = at[index as usize].take() {
                model.remove(&(old, index));
            }
            if let Some(new) = new {
                model.insert((new, index));
            }
            at[index as usize] = new;
            timers.set(index, new);
            assert_eq!(timers.next(), model.first().map(|t| t.0));
        }
        while let Some(index) = timers.expired(start + Duration::from_secs(1)) {
            assert_eq!(at[index as usize], timers.next());
            timers.set(index, None);
        }
        assert_eq!(timers.next(), None);
    }

    #[test]
    fn token_bucket_refills() {
        let now = Instant::now();
        let mut bucket = TokenBucket::new(10, 2);
        assert!(bucket.take(now) && bucket.take(now) && !bucket.take(now));
        assert!(!bucket.take(now + Duration::from_millis(50)));
        assert!(bucket.take(now + Duration::from_millis(100)));
        assert!(!bucket.take(now + Duration::from_millis(100)));
    }
}
