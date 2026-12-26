//! Packets that wait for the device.

use std::collections::VecDeque;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::{Deref, DerefMut};
use std::time::Instant;

use crate::config::{Config, Scheduler};
use crate::fair_queue::{Class, FairQueue};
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

enum Queue {
    Fifo { packets: VecDeque<OutPacket>, bytes: usize },
    Fair(FairQueue<OutPacket>),
}

pub(crate) struct Output {
    queue: Queue,
    max_packets: usize,
    max_bytes: usize,
    /// Packets that were dropped to make room, or since they waited for too long.
    pub dropped: Vec<OutPacket>,
}

impl Output {
    pub fn new(config: &Config) -> Self {
        let (max_packets, max_bytes) = (config.queue_packets, config.output_bytes());
        let queue = match config.scheduler {
            Scheduler::Fifo => Queue::Fifo { packets: VecDeque::new(), bytes: 0 },
            Scheduler::Fair => Queue::Fair(FairQueue::new(max_packets, max_bytes, config.mtu.max(1514))),
        };
        Output { queue, max_packets, max_bytes, dropped: Vec::new() }
    }

    pub fn len(&self) -> usize {
        match &self.queue {
            Queue::Fifo { packets, .. } => packets.len(),
            Queue::Fair(q) => q.len(),
        }
    }

    pub fn bytes(&self) -> usize {
        match &self.queue {
            Queue::Fifo { bytes, .. } => *bytes,
            Queue::Fair(q) => q.bytes(),
        }
    }

    pub fn has_capacity(&self, len: usize) -> bool {
        match &self.queue {
            Queue::Fifo { packets, bytes } => {
                packets.len() < self.max_packets && bytes + len <= self.max_bytes
            }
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
        match &mut self.queue {
            Queue::Fifo { packets, bytes } => {
                if packets.len() >= self.max_packets || *bytes + len > self.max_bytes {
                    return Err(packet);
                }
                *bytes += len;
                packets.push_back(packet);
                Ok(())
            }
            Queue::Fair(q) => q.push(classify(&packet), len, packet, now, &mut self.dropped),
        }
    }

    pub fn pop(&mut self, now: Instant) -> Option<OutPacket> {
        match &mut self.queue {
            Queue::Fifo { packets, bytes } => {
                let packet = packets.pop_front()?;
                *bytes -= packet.len();
                Some(packet)
            }
            Queue::Fair(q) => q.pop(now, &mut self.dropped),
        }
    }
}

/// The host is where the packet goes, so that hosts behind the device cannot
/// choose who they are. Packets that keep connections going get a larger share.
fn classify(b: &[u8]) -> Class {
    fn hash(bytes: impl IntoIterator<Item = u8>) -> u64 {
        bytes.into_iter().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3))
    }
    fn octets(a: IpAddr) -> [u8; 16] {
        match a {
            IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
            IpAddr::V6(a) => a.octets(),
        }
    }
    // The stack has built the packet, so there are no extension headers but its own.
    let (src, dst, protocol, transport, fragment): (IpAddr, IpAddr, u8, &[u8], bool) = if b[0] >> 4 == 4 {
        let address = |at: usize| Ipv4Addr::new(b[at], b[at + 1], b[at + 2], b[at + 3]).into();
        (address(12), address(16), b[9], &b[20..], be16(b, 6) & 0x3fff != 0)
    } else {
        let address = |at: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&b[at..at + 16]).unwrap()).into();
        (address(8), address(24), b[6], &b[40..], b[6] == IPV6_FRAGMENT)
    };
    let ports = if !fragment && matches!(protocol, TCP | UDP) { &transport[..4] } else { &[] };
    let flow =
        hash(octets(src).into_iter().chain(octets(dst)).chain([protocol]).chain(ports.iter().copied()));
    let weight = match protocol {
        ICMP | ICMPV6 if !fragment => 2,
        TCP => {
            let control = TcpFlags(transport[13]).has(TcpFlags::FIN | TcpFlags::SYN | TcpFlags::RST);
            let empty = usize::from(transport[12] >> 4) * 4 == transport.len();
            if control || empty { 4 } else { 1 }
        }
        _ => 1,
    };
    Class { host: hash(octets(dst)), flow, weight }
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
