//! Packets that wait for the device, and connections that wait to make some.
//!
//! Data is not put into packets before the device takes them. So it waits in one place
//! only, the packets are still in the caches, and what they say is up to date.

use std::collections::VecDeque;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::{Deref, DerefMut};
use std::time::Instant;

use crate::config::{Config, Scheduler};
use crate::fair_queue::{Class, FairQueue};
use crate::util::Key;
use crate::wire::{ICMP, ICMPV6, IPV6_FRAGMENT, IpPacket, TCP, TcpFlags, UDP, be16};

/// A packet for the device. It dereferences to the bytes of the IP packet.
///
/// [`Stack::recycle`](crate::Stack::recycle) saves the stack an allocation.
pub struct OutPacket {
    pub(crate) buf: Vec<u8>,
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) gso_size: usize,
}

impl OutPacket {
    /// If this is set, the packet is larger than the MTU. The device has to split its
    /// data into segments of this many bytes and complete their checksums: the
    /// checksum field has the sum of the pseudo-header, as with `CHECKSUM_PARTIAL`
    /// of Linux.
    pub fn gso_size(&self) -> Option<usize> {
        (self.gso_size > 0).then_some(self.gso_size)
    }

    /// The packet with the [headroom](Config::headroom) in front of it, which has
    /// arbitrary contents until it is written to.
    pub fn with_headroom(&mut self) -> &mut [u8] {
        &mut self.buf[..self.end]
    }

    /// What comes after the IP header, in a packet that the stack has built.
    pub(crate) fn transport(&mut self) -> &mut [u8] {
        let header = if self[0] >> 4 == 4 { 20 } else { 40 };
        &mut self[header..]
    }

    /// Takes the bytes, including the headroom.
    pub fn into_vec(mut self) -> Vec<u8> {
        self.buf.truncate(self.end);
        self.buf
    }
}

impl Deref for OutPacket {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.buf[self.start..self.end]
    }
}

impl DerefMut for OutPacket {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.start..self.end]
    }
}

impl AsRef<[u8]> for OutPacket {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl fmt::Debug for OutPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("OutPacket");
        s.field("len", &self.len());
        if let Ok(p) = IpPacket::parse(self) {
            s.field("src", &p.src).field("dst", &p.dst).field("protocol", &p.protocol);
        }
        s.field("gso_size", &self.gso_size()).finish()
    }
}

/// How many bytes a connection sends in its turn, if it is not alone. That is at least
/// one packet.
const TURN: usize = 16 << 10;

/// What comes out of the queue.
pub(crate) enum Next {
    Packet(OutPacket),
    /// It can send this many bytes now.
    Turn(Key, usize),
}

enum Queue {
    Fifo { items: VecDeque<Next>, count: usize, bytes: usize },
    Fair(FairQueue<Next>),
}

impl Next {
    fn packet(self) -> Option<OutPacket> {
        match self {
            Next::Packet(packet) => Some(packet),
            Next::Turn(..) => None,
        }
    }
}

pub(crate) struct Output {
    queue: Queue,
    max_packets: usize,
    max_bytes: usize,
    /// The largest packet.
    largest: usize,
    /// What a connection has made in its turn. This goes first.
    made: VecDeque<OutPacket>,
    /// How much it can still send, while it is its turn.
    turn: Option<usize>,
    /// Packets that were dropped to make room, or since they waited for too long.
    pub dropped: Vec<OutPacket>,
}

impl Output {
    pub fn new(config: &Config) -> Self {
        let (max_packets, max_bytes) = (config.queue_packets, config.output_bytes());
        let quantum = config.mtu.max(1514);
        let queue = match config.scheduler {
            Scheduler::Fifo => Queue::Fifo { items: VecDeque::new(), count: 0, bytes: 0 },
            Scheduler::Fair => Queue::Fair(FairQueue::new(max_packets, max_bytes, quantum)),
        };
        Output {
            queue,
            max_packets,
            max_bytes,
            largest: quantum.max(config.gso_max_size),
            made: VecDeque::new(),
            turn: None,
            dropped: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        match &self.queue {
            Queue::Fifo { count, .. } => *count + self.made.len(),
            Queue::Fair(q) => q.len() + self.made.len(),
        }
    }

    pub fn bytes(&self) -> usize {
        let queued = match &self.queue {
            Queue::Fifo { bytes, .. } => *bytes,
            Queue::Fair(q) => q.bytes(),
        };
        queued + self.made.iter().map(|packet| packet.len()).sum::<usize>()
    }

    pub fn has_capacity(&self, len: usize) -> bool {
        if self.turn.is_some() {
            return true;
        }
        match &self.queue {
            Queue::Fifo { count, bytes, .. } => *count < self.max_packets && bytes + len <= self.max_bytes,
            Queue::Fair(q) => q.has_capacity(len),
        }
    }

    /// Like [`has_capacity`](Self::has_capacity), for a packet that nobody sends again. It
    /// may take the place of others in a fair queue, if their host has more of them.
    /// Connections rather wait.
    pub fn admits_datagram(&self, len: usize) -> bool {
        match &self.queue {
            Queue::Fifo { .. } => self.has_capacity(len),
            Queue::Fair(_) => len <= self.max_bytes,
        }
    }

    pub fn push(&mut self, packet: OutPacket, now: Instant) -> Result<(), OutPacket> {
        let len = packet.len();
        if self.turn.is_some() {
            self.made.push_back(packet);
            return Ok(());
        }
        match &mut self.queue {
            Queue::Fifo { items, count, bytes } => {
                if *count >= self.max_packets || *bytes + len > self.max_bytes {
                    return Err(packet);
                }
                *bytes += len;
                *count += 1;
                items.push_back(Next::Packet(packet));
                Ok(())
            }
            Queue::Fair(q) => {
                let mut dropped = Vec::new();
                let result = q.push(classify(&packet), len, Next::Packet(packet), now, &mut dropped);
                self.dropped.extend(dropped.into_iter().filter_map(Next::packet));
                result.map_err(|next| next.packet().expect("it is what was pushed"))
            }
        }
    }

    /// How much the connection that is looked at can send now. If nobody waits, this
    /// need not wait for its turn.
    pub fn allowance(&self) -> usize {
        match self.turn {
            Some(left) => left,
            None if self.is_idle() => self.burst(),
            None => 0,
        }
    }

    fn is_idle(&self) -> bool {
        self.made.is_empty()
            && match &self.queue {
                Queue::Fifo { items, .. } => items.is_empty(),
                Queue::Fair(q) => q.is_idle(),
            }
    }

    /// The most to send at once. With many, nobody should have to wait for long.
    fn burst(&self) -> usize {
        match &self.queue {
            Queue::Fair(q) if !q.is_idle() => self.largest,
            _ => TURN.max(self.largest),
        }
    }

    /// Lets a connection wait for its turn, in which it has up to `bytes` to send.
    pub fn push_turn(&mut self, key: Key, local: SocketAddr, remote: SocketAddr, bytes: usize, now: Instant) {
        let bytes = bytes.min(self.burst());
        let turn = Next::Turn(key, bytes);
        match &mut self.queue {
            Queue::Fifo { items, .. } => items.push_back(turn),
            Queue::Fair(q) => {
                let mut ports = [0; 4];
                ports[..2].copy_from_slice(&local.port().to_be_bytes());
                ports[2..].copy_from_slice(&remote.port().to_be_bytes());
                q.push_turn(class(local.ip(), remote.ip(), TCP, &ports, 1), bytes, turn, now);
            }
        }
    }

    /// Whatever is sent until [`end_turn`](Self::end_turn) comes next.
    pub fn begin_turn(&mut self, bytes: usize) {
        self.turn = Some(bytes);
    }

    pub fn end_turn(&mut self) {
        self.turn = None;
    }

    pub fn pop(&mut self, now: Instant) -> Option<Next> {
        if let Some(packet) = self.made.pop_front() {
            return Some(Next::Packet(packet));
        }
        match &mut self.queue {
            Queue::Fifo { items, count, bytes } => {
                let next = items.pop_front()?;
                if let Next::Packet(packet) = &next {
                    *bytes -= packet.len();
                    *count -= 1;
                }
                Some(next)
            }
            Queue::Fair(q) => {
                let mut dropped = Vec::new();
                let next = q.pop(now, &mut dropped);
                self.dropped.extend(dropped.into_iter().filter_map(Next::packet));
                next
            }
        }
    }
}

/// The host is where the packet goes, so that hosts behind the device cannot
/// choose who they are.
fn class(src: IpAddr, dst: IpAddr, protocol: u8, ports: &[u8], weight: u8) -> Class {
    fn hash(bytes: impl IntoIterator<Item = u8>) -> u64 {
        bytes.into_iter().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3))
    }
    fn octets(a: IpAddr) -> [u8; 16] {
        match a {
            IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
            IpAddr::V6(a) => a.octets(),
        }
    }
    let flow =
        hash(octets(src).into_iter().chain(octets(dst)).chain([protocol]).chain(ports.iter().copied()));
    Class { host: hash(octets(dst)), flow, weight }
}

/// Packets that keep connections going get a larger share.
fn classify(b: &[u8]) -> Class {
    // The stack has built the packet, so there are no extension headers but its own.
    let (src, dst, protocol, transport, fragment): (IpAddr, IpAddr, u8, &[u8], bool) = if b[0] >> 4 == 4 {
        let address = |at: usize| Ipv4Addr::new(b[at], b[at + 1], b[at + 2], b[at + 3]).into();
        (address(12), address(16), b[9], &b[20..], be16(b, 6) & 0x3fff != 0)
    } else {
        let address = |at: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&b[at..at + 16]).unwrap()).into();
        (address(8), address(24), b[6], &b[40..], b[6] == IPV6_FRAGMENT)
    };
    let ports: &[u8] = if !fragment && matches!(protocol, TCP | UDP) { &transport[..4] } else { &[] };
    let weight = match protocol {
        ICMP | ICMPV6 if !fragment => 2,
        TCP => {
            let control = TcpFlags(transport[13]).has(TcpFlags::FIN | TcpFlags::SYN | TcpFlags::RST);
            let empty = usize::from(transport[12] >> 4) * 4 == transport.len();
            if control || empty { 4 } else { 1 }
        }
        _ => 1,
    };
    class(src, dst, protocol, ports, weight)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::fill_ip_header;

    fn packet(dst: &str, protocol: u8, transport: &[u8]) -> Vec<u8> {
        let dst: IpAddr = dst.parse().unwrap();
        let src: IpAddr = if dst.is_ipv4() { "192.0.2.1" } else { "2001:db8::1" }.parse().unwrap();
        let header = if dst.is_ipv4() { 20 } else { 40 };
        let mut b = vec![0; header + transport.len()];
        b[header..].copy_from_slice(transport);
        fill_ip_header(&mut b, src, dst, protocol, 0);
        b
    }

    #[test]
    fn classes() {
        for (a, b) in [("192.0.2.2", "192.0.2.3"), ("2001:db8::2", "2001:db8::3")] {
            let mut data = [0; 30];
            data[12] = 5 << 4;
            data[3] = 80;
            let first = classify(&packet(a, TCP, &data));
            assert_eq!((first, first.weight), (classify(&packet(a, TCP, &data)), 1));
            assert_ne!(first.host, classify(&packet(b, TCP, &data)).host);
            data[3] = 81;
            let other = classify(&packet(a, TCP, &data));
            assert_eq!(first.host, other.host);
            assert_ne!(first.flow, other.flow);
            assert_eq!(classify(&packet(a, TCP, &data[..20])).weight, 4);
            data[13] = TcpFlags::FIN.0;
            assert_eq!(classify(&packet(a, TCP, &data)).weight, 4);
        }
    }
}
