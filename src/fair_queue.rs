//! A queue that is fair to hosts, and to the flows of each host.
//!
//! Hosts take turns by deficit round robin, and so do the flows of a host, so that
//! a host does not get more by opening more flows. In each flow, packets are
//! dropped as by CoDel (RFC 8289) if they had to wait for too long.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

const TARGET: Duration = Duration::from_millis(5);
const INTERVAL: Duration = Duration::from_millis(100);
/// A few descriptors are kept, since flows come and go with every packet.
const SPARES: usize = 64;

/// The place of a packet in the queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Class {
    pub host: u64,
    pub flow: u64,
    /// Its share, from 1 to 4, relative to that of other flows of the host.
    pub weight: u8,
}

struct Item<T> {
    value: T,
    bytes: usize,
    weight: u8,
    at: Instant,
}

struct Flow<T> {
    items: VecDeque<Item<T>>,
    bytes: usize,
    deficit: usize,
    /// When the queue has been too long for long enough.
    drop_from: Option<Instant>,
    /// When to drop the next packet, and how many were dropped already.
    dropping: Option<(Instant, u32)>,
}

struct Group<T> {
    flows: HashMap<u64, Flow<T>>,
    turns: VecDeque<u64>,
    count: usize,
    bytes: usize,
    deficit: i64,
}

pub(crate) struct FairQueue<T> {
    groups: HashMap<u64, Group<T>>,
    turns: VecDeque<u64>,
    spare_groups: Vec<Group<T>>,
    spare_queues: Vec<VecDeque<Item<T>>>,
    max_items: usize,
    max_bytes: usize,
    quantum: usize,
    count: usize,
    bytes: usize,
}

impl<T> FairQueue<T> {
    pub fn new(max_items: usize, max_bytes: usize, quantum: usize) -> Self {
        FairQueue {
            groups: HashMap::new(),
            turns: VecDeque::new(),
            spare_groups: Vec::new(),
            spare_queues: Vec::new(),
            max_items,
            max_bytes,
            quantum,
            count: 0,
            bytes: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// What a single flow can have. Some room is left for others.
    fn flow_bytes(&self) -> usize {
        self.max_bytes - self.quantum.min(self.max_bytes / 4)
    }

    pub fn has_capacity(&self, bytes: usize) -> bool {
        if self.count == 0 {
            return bytes <= self.max_bytes;
        }
        self.count < (self.max_items - 1).max(1) && self.bytes + bytes <= self.flow_bytes()
    }

    /// Adds a packet. If the queue is full, it may take the place of others from
    /// the host with the most, which are added to `dropped`.
    pub fn push(
        &mut self,
        class: Class,
        bytes: usize,
        value: T,
        now: Instant,
        dropped: &mut Vec<T>,
    ) -> Result<(), T> {
        if bytes > self.max_bytes {
            return Err(value);
        }
        if let Some(flow) = self.groups.get(&class.host).and_then(|g| g.flows.get(&class.flow))
            && (flow.items.len() >= (self.max_items - 1).max(1) || flow.bytes + bytes > self.flow_bytes())
        {
            return Err(value);
        }
        while self.count >= self.max_items || self.bytes + bytes > self.max_bytes {
            let own = self.groups.get(&class.host).map(|g| g.bytes);
            let heaviest = |a: &&u64, b: &&u64| self.groups[*a].bytes.cmp(&self.groups[*b].bytes);
            let victim = *self.turns.iter().max_by(heaviest).expect("a full queue is not empty");
            let group = self.groups.get_mut(&victim).expect("it has turns");
            if victim == class.host || own.is_some_and(|own| own >= group.bytes) {
                return Err(value);
            }
            let flow = *group.turns.iter().max_by_key(|f| group.flows[*f].bytes).expect("it has packets");
            dropped.push(self.take(victim, flow).value);
        }
        let quantum = self.quantum;
        let group = self.groups.entry(class.host).or_insert_with(|| {
            self.turns.push_back(class.host);
            let mut group = self.spare_groups.pop().unwrap_or_else(|| Group {
                flows: HashMap::new(),
                turns: VecDeque::new(),
                count: 0,
                bytes: 0,
                deficit: 0,
            });
            group.deficit = quantum as i64;
            group
        });
        let flow = group.flows.entry(class.flow).or_insert_with(|| {
            group.turns.push_back(class.flow);
            let items = self.spare_queues.pop().unwrap_or_default();
            Flow { items, bytes: 0, deficit: 0, drop_from: None, dropping: None }
        });
        flow.items.push_back(Item { value, bytes, weight: class.weight, at: now });
        flow.bytes += bytes;
        group.bytes += bytes;
        group.count += 1;
        self.bytes += bytes;
        self.count += 1;
        Ok(())
    }

    /// Removes the first packet of a flow, and what is empty then.
    fn take(&mut self, host: u64, key: u64) -> Item<T> {
        let group = self.groups.get_mut(&host).expect("the caller has found it");
        let flow = group.flows.get_mut(&key).expect("the caller has found it");
        let item = flow.items.pop_front().expect("flows are not empty");
        flow.bytes -= item.bytes;
        group.bytes -= item.bytes;
        group.count -= 1;
        self.bytes -= item.bytes;
        self.count -= 1;
        if flow.items.is_empty() {
            let flow = group.flows.remove(&key).expect("it was just there");
            remove(&mut group.turns, key);
            if self.spare_queues.len() < SPARES && flow.items.capacity() <= 128 {
                self.spare_queues.push(flow.items);
            }
        }
        if group.count == 0 {
            let group = self.groups.remove(&host).expect("it was just there");
            remove(&mut self.turns, host);
            if self.spare_groups.len() < SPARES && group.flows.capacity() <= 32 {
                self.spare_groups.push(group);
            }
        }
        item
    }

    /// The next packet. Those that waited for too long are added to `dropped`.
    pub fn pop(&mut self, now: Instant, dropped: &mut Vec<T>) -> Option<T> {
        loop {
            let host = *self.turns.front()?;
            let alone = self.turns.len() == 1;
            let group = self.groups.get_mut(&host).expect("it has turns");
            if group.deficit <= 0 {
                if alone {
                    group.deficit = self.quantum as i64;
                } else {
                    group.deficit += self.quantum as i64;
                    self.turns.rotate_left(1);
                    continue;
                }
            }
            let item = self.pop_from(host, now, dropped);
            if let Some(group) = self.groups.get_mut(&host) {
                group.deficit -= item.as_ref().map_or(0, |i| i.bytes as i64);
                if group.deficit <= 0 {
                    group.deficit += self.quantum as i64;
                    self.turns.rotate_left(1);
                }
            }
            if let Some(item) = item {
                return Some(item.value);
            }
        }
    }

    fn pop_from(&mut self, host: u64, now: Instant, dropped: &mut Vec<T>) -> Option<Item<T>> {
        loop {
            let group = self.groups.get_mut(&host)?;
            let key = *group.turns.front()?;
            let alone = group.turns.len() == 1;
            let congested = group.bytes > self.quantum && group.count > 1;
            let flow = group.flows.get_mut(&key).expect("it has turns");
            let first = flow.items.front().expect("flows are not empty");
            if flow.deficit < first.bytes {
                if alone {
                    flow.deficit = first.bytes;
                } else {
                    flow.deficit += self.quantum * usize::from(first.weight.clamp(1, 4));
                    group.turns.rotate_left(1);
                    continue;
                }
            }
            if !(congested && now.saturating_duration_since(first.at) > TARGET) {
                (flow.drop_from, flow.dropping) = (None, None);
            } else {
                let from = *flow.drop_from.get_or_insert(now + INTERVAL);
                let count = match flow.dropping {
                    Some((next, count)) if now >= next => Some(count + 1),
                    None if now >= from => Some(1),
                    _ => None,
                };
                if let Some(count) = count {
                    flow.dropping = Some((now + INTERVAL.div_f64(f64::from(count).sqrt()), count));
                    dropped.push(self.take(host, key).value);
                    continue;
                }
            }
            let item = self.take(host, key);
            if let Some(group) = self.groups.get_mut(&host)
                && let Some(flow) = group.flows.get_mut(&key)
            {
                flow.deficit -= item.bytes;
                if flow.deficit < flow.items.front().expect("flows are not empty").bytes {
                    group.turns.rotate_left(1);
                }
            }
            return Some(item);
        }
    }
}

/// It is nearly always the first.
fn remove(turns: &mut VecDeque<u64>, key: u64) {
    if let Some(at) = turns.iter().position(|k| *k == key) {
        turns.remove(at);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(host: u64, flow: u64) -> Class {
        Class { host, flow, weight: 1 }
    }

    #[test]
    fn hosts_share_by_bytes_whatever_their_flows() {
        let now = Instant::now();
        let mut q = FairQueue::new(10_000, 100_000_000, 1500);
        let mut dropped = Vec::new();
        for i in 0..2000 {
            // The second host has 50 flows with small packets.
            q.push(class(1, 1), 1500, 1, now, &mut dropped).unwrap();
            q.push(class(2, i % 50), 500, 2, now, &mut dropped).unwrap();
        }
        let mut bytes = [0; 3];
        for _ in 0..1200 {
            match q.pop(now, &mut dropped).unwrap() {
                1 => bytes[1] += 1500,
                _ => bytes[2] += 500,
            }
        }
        let ratio = f64::from(bytes[1]) / f64::from(bytes[2]);
        assert!((0.95..1.05).contains(&ratio), "{bytes:?}");
        assert!(dropped.is_empty());
    }

    #[test]
    fn weights_do_not_starve() {
        let now = Instant::now();
        let mut q = FairQueue::new(10_000, 100_000_000, 1000);
        let mut dropped = Vec::new();
        for _ in 0..1000 {
            q.push(class(1, 1), 1000, 1, now, &mut dropped).unwrap();
            q.push(Class { host: 1, flow: 2, weight: 4 }, 1000, 2, now, &mut dropped).unwrap();
        }
        let popped: Vec<_> = (0..500).map(|_| q.pop(now, &mut dropped).unwrap()).collect();
        let light = popped.iter().filter(|v| **v == 1).count();
        assert!((80..130).contains(&light), "{light}");
    }

    #[test]
    fn a_full_queue_makes_room_for_others() {
        let now = Instant::now();
        let mut q = FairQueue::new(10, 1_000_000, 1500);
        let mut dropped = Vec::new();
        let accepted = (0..20).filter(|i| q.push(class(1, 1), 1000, *i, now, &mut dropped).is_ok()).count();
        assert_eq!((accepted, q.has_capacity(1)), (9, false));
        for i in 100..105 {
            q.push(class(i, 1), 100, i, now, &mut dropped).unwrap();
        }
        assert_eq!((q.len(), dropped), (10, vec![0, 1, 2, 3]));
    }

    #[test]
    fn long_queues_are_shortened() {
        let start = Instant::now();
        let mut q = FairQueue::new(10_000, 100_000_000, 1500);
        let (mut dropped, mut sent) = (Vec::new(), 0);
        // Twice as much comes in as goes out.
        for ms in 0..1000 {
            let now = start + Duration::from_millis(ms);
            for _ in 0..2 {
                q.push(class(1, 1), 1500, ms, now, &mut dropped).unwrap();
            }
            sent += u64::from(q.pop(now, &mut dropped).is_some());
        }
        assert_eq!(sent, 1000);
        assert!(dropped.len() > 20, "{}", dropped.len());
        assert_eq!(q.len() + dropped.len() + 1000, 2000);
    }

    #[test]
    fn short_queues_are_left_alone() {
        let start = Instant::now();
        let mut q = FairQueue::new(100, 1_000_000, 1500);
        let mut dropped = Vec::new();
        for ms in 0..1000 {
            q.push(class(ms % 3, ms % 7), 1500, ms, start + Duration::from_millis(ms), &mut dropped).unwrap();
            assert!(q.pop(start + Duration::from_millis(ms + 50), &mut dropped).is_some());
        }
        assert!(dropped.is_empty() && q.len() == 0 && q.bytes() == 0 && q.groups.is_empty());
    }
}
