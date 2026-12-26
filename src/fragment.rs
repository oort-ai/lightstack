use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::time::Instant;

use crate::error::Error;
use crate::shared::Shared;
use crate::stack::Stack;
use crate::wire::{IPV6_FRAGMENT, IpPacket, checksum, fill_ip_header, ip_header_len, put16, put32};

const GROUP_CHARGE: usize = 384;
const PART_CHARGE: usize = 64;
const MAX_PARTS: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct GroupKey {
    src: IpAddr,
    dst: IpAddr,
    id: u32,
    protocol: u8,
}

struct Group {
    /// Its place in the order of arrival.
    place: u64,
    expires: Instant,
    parts: Vec<(usize, Vec<u8>)>,
    bytes: usize,
    /// The size of the whole, if the last fragment is there.
    end: Option<usize>,
    /// Something was wrong. The rest is dropped too, so that nobody can choose
    /// what a datagram looks like in the end.
    poisoned: bool,
}

/// Datagrams of which only some fragments have arrived.
#[derive(Default)]
pub(crate) struct Fragments {
    groups: HashMap<GroupKey, Group>,
    order: BTreeMap<u64, GroupKey>,
    next: u64,
    bytes: usize,
}

impl Fragments {
    pub fn len(&self) -> usize {
        self.groups.len()
    }

    pub fn deadline(&self) -> Option<Instant> {
        // All of them wait for the same time.
        let (_, key) = self.order.first_key_value()?;
        Some(self.groups[key].expires)
    }

    pub fn expire(&mut self, sh: &mut Shared) {
        while self.deadline().is_some_and(|at| at <= sh.now) {
            self.remove_oldest(sh);
        }
    }

    fn remove_oldest(&mut self, sh: &mut Shared) {
        if let Some((_, key)) = self.order.pop_first()
            && let Some(mut group) = self.groups.remove(&key)
        {
            self.discard(sh, &mut group);
            sh.mem.release(GROUP_CHARGE);
        }
    }

    fn discard(&mut self, sh: &mut Shared, group: &mut Group) {
        sh.mem.release(group.bytes + group.parts.len() * PART_CHARGE);
        self.bytes -= group.bytes;
        group.bytes = 0;
        group.parts = Vec::new();
    }

    /// Adds a fragment, and returns the packet if this was the last one.
    pub fn add(&mut self, sh: &mut Shared, p: &IpPacket<'_>) -> Result<Option<Vec<u8>>, Error> {
        let fragment = p.fragment.expect("the caller has checked it");
        let key = GroupKey { src: p.src, dst: p.dst, id: fragment.id, protocol: p.protocol };
        let mut group = match self.groups.remove(&key) {
            Some(group) => group,
            None => {
                if self.groups.len() >= sh.config.max_fragment_groups {
                    self.remove_oldest(sh);
                }
                if !sh.mem.reserve(GROUP_CHARGE) {
                    return Err(Error::Limit);
                }
                self.next += 1;
                self.order.insert(self.next, key);
                let expires = sh.now + sh.config.fragment_timeout;
                Group { place: self.next, expires, parts: Vec::new(), bytes: 0, end: None, poisoned: false }
            }
        };
        let result = if group.poisoned {
            Err(Error::Malformed)
        } else {
            self.insert(sh, &mut group, fragment.offset, fragment.more, p.payload)
        };
        match result {
            Ok(false) => {
                self.groups.insert(key, group);
                Ok(None)
            }
            Ok(true) => {
                let packet = assemble(&key, &group);
                self.discard(sh, &mut group);
                sh.mem.release(GROUP_CHARGE);
                self.order.remove(&group.place);
                packet.map(Some)
            }
            Err(error) => {
                self.discard(sh, &mut group);
                group.poisoned = true;
                self.groups.insert(key, group);
                Err(error)
            }
        }
    }

    /// Returns whether the datagram is complete.
    fn insert(
        &mut self,
        sh: &mut Shared,
        group: &mut Group,
        start: usize,
        more: bool,
        data: &[u8],
    ) -> Result<bool, Error> {
        let end = start + data.len();
        if group.end.is_some_and(|last| end > last || !more && end != last) {
            return Err(Error::Malformed);
        }
        for (offset, part) in &group.parts {
            let part_end = offset + part.len();
            if (*offset, part_end) == (start, end) && part == data {
                // The network can duplicate packets.
                return Ok(false);
            }
            // RFC 5722.
            if start < part_end && *offset < end || !more && part_end > end {
                return Err(Error::Malformed);
            }
        }
        if group.parts.len() >= MAX_PARTS
            || self.bytes + data.len() > sh.config.max_fragment_bytes
            || !sh.mem.reserve(data.len() + PART_CHARGE)
        {
            return Err(Error::Limit);
        }
        group.parts.push((start, data.to_vec()));
        group.bytes += data.len();
        self.bytes += data.len();
        if !more {
            group.end = Some(end);
        }
        Ok(group.end == Some(group.bytes))
    }
}

fn assemble(key: &GroupKey, group: &Group) -> Result<Vec<u8>, Error> {
    let header = ip_header_len(key.src, key.dst, group.bytes)?;
    let mut packet = vec![0; header + group.bytes];
    for (offset, part) in &group.parts {
        packet[header + offset..][..part.len()].copy_from_slice(part);
    }
    fill_ip_header(&mut packet, key.src, key.dst, key.protocol, key.id as u16);
    Ok(packet)
}

impl Stack {
    /// Sends a packet with `len` bytes that `fill` writes, in fragments if it is
    /// larger than the MTU.
    pub(crate) fn send_datagram(
        &mut self,
        src: IpAddr,
        dst: IpAddr,
        protocol: u8,
        len: usize,
        fill: impl FnOnce(&mut [u8]),
    ) -> Result<(), Error> {
        let header = ip_header_len(src, dst, len)?;
        let mtu = self.sh.config.mtu;
        if header + len <= mtu {
            let mut packet = self.sh.packet(src, dst, protocol, len)?;
            fill(packet.transport());
            return self.sh.send(packet);
        }
        let extension = if src.is_ipv6() { 8 } else { 0 };
        let size = (mtu - header - extension) & !7;
        // A part of it would be of no use.
        let count = len.div_ceil(size);
        if !self.sh.out.has_capacity(len + count * (header + extension))
            || self.sh.out.len() + count > self.sh.config.queue_packets
        {
            return Err(Error::WouldBlock);
        }
        let mut whole = self.sh.mem.alloc(len, 0).ok_or(Error::Limit)?;
        fill(&mut whole[..len]);
        let id = self.sh.next_ident();
        let mut result = Ok(());
        for offset in (0..len).step_by(size) {
            let part = &whole[offset..len.min(offset + size)];
            result = self.send_fragment((src, dst), protocol, id, offset, offset + part.len() < len, part);
            if result.is_err() {
                break;
            }
        }
        self.sh.mem.free(whole);
        result
    }

    fn send_fragment(
        &mut self,
        (src, dst): (IpAddr, IpAddr),
        protocol: u8,
        id: u32,
        offset: usize,
        more: bool,
        data: &[u8],
    ) -> Result<(), Error> {
        if src.is_ipv4() {
            let mut packet = self.sh.packet_with_id(src, dst, protocol, data.len(), id as u16)?;
            packet.transport().copy_from_slice(data);
            let flags = if more { 0x2000 } else { 0 };
            put16(&mut packet, 6, flags | (offset / 8) as u16);
            put16(&mut packet, 10, 0);
            let sum = checksum(&packet[..20]);
            put16(&mut packet, 10, sum);
            return self.sh.send(packet);
        }
        let mut packet = self.sh.packet(src, dst, IPV6_FRAGMENT, 8 + data.len())?;
        let b = packet.transport();
        (b[0], b[1]) = (protocol, 0);
        put16(b, 2, offset as u16 | u16::from(more));
        put32(b, 4, id);
        b[8..].copy_from_slice(data);
        self.sh.send(packet)
    }
}
