//! What connections and the rest of the stack have in common.

use std::hash::Hash;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::memory::Memory;
use crate::output::{OutPacket, Output};
use crate::util::{Secret, TokenBucket};
use crate::wire::{TCP, fill_ip_header, ip_header_len};
use crate::{Error, Stats};

pub(crate) struct Shared {
    pub config: Config,
    pub mem: Memory,
    pub out: Output,
    pub stats: Stats,
    pub now: Instant,
    pub epoch: Instant,
    pub icmp: TokenBucket,
    secret: Secret,
    counter: u64,
    ident: u32,
}

impl Shared {
    pub fn new(config: Config, now: Instant) -> Self {
        let secret = Secret::new(config.seed);
        Shared {
            mem: Memory::new(config.memory_limit),
            out: Output::new(&config),
            stats: Stats::default(),
            now,
            epoch: now,
            icmp: TokenBucket::new(config.icmp_per_second, config.icmp_per_second),
            ident: secret.hash("ident") as u32,
            secret,
            counter: 0,
            config,
        }
    }

    pub fn random(&mut self) -> u64 {
        self.counter += 1;
        self.secret.hash(self.counter)
    }

    /// The same number for the same value.
    pub fn hash(&self, value: impl Hash) -> u64 {
        self.secret.hash(value)
    }

    pub fn next_ident(&mut self) -> u32 {
        self.ident = self.ident.wrapping_add(1);
        self.ident
    }

    /// For TCP timestamps, which count milliseconds.
    pub fn timestamp(&self) -> u32 {
        self.now.saturating_duration_since(self.epoch).as_millis() as u32
    }

    #[inline]
    pub fn offset_ns(&self, at: Instant) -> u64 {
        at.saturating_duration_since(self.epoch).as_nanos().min(u64::MAX as u128) as u64
    }

    #[inline]
    pub fn now_ns(&self) -> u64 {
        self.offset_ns(self.now)
    }

    #[inline]
    pub fn instant(&self, ns: u64) -> Instant {
        self.epoch + Duration::from_nanos(ns)
    }

    /// A packet with an IP header, and `len` arbitrary bytes for what it carries.
    /// It has to be [sent](Self::send), which frees it if that fails.
    pub fn packet(&mut self, src: IpAddr, dst: IpAddr, protocol: u8, len: usize) -> Result<OutPacket, Error> {
        let id = self.next_ident() as u16;
        self.packet_with_id(src, dst, protocol, len, id)
    }

    pub fn packet_with_id(
        &mut self,
        src: IpAddr,
        dst: IpAddr,
        protocol: u8,
        len: usize,
        id: u16,
    ) -> Result<OutPacket, Error> {
        let len = ip_header_len(src, dst, len)? + len;
        let room = if protocol == TCP { self.out.has_capacity(len) } else { self.out.admits_datagram(len) };
        if !room {
            return Err(Error::WouldBlock);
        }
        let start = self.config.headroom;
        let buf = self.mem.alloc(start + len, 0).ok_or(Error::Limit)?;
        let mut packet = OutPacket { buf, start, end: start + len, gso_size: 0 };
        fill_ip_header(&mut packet, src, dst, protocol, id);
        Ok(packet)
    }

    pub fn send(&mut self, packet: OutPacket) -> Result<(), Error> {
        let result = self.out.push(packet, self.now);
        self.free_dropped();
        result.map_err(|packet| {
            self.mem.free(packet.buf);
            Error::WouldBlock
        })
    }

    pub fn free_dropped(&mut self) {
        for packet in self.out.dropped.drain(..) {
            self.stats.queue_drops += 1;
            self.mem.free(packet.buf);
        }
    }
}
