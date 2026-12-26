use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use crate::config::{Config, ConfigError};
use crate::error::Error;
use crate::fragment::Fragments;
use crate::icmp::Ping;
use crate::memory::HEADROOM;
use crate::output::{Next, OutPacket};
use crate::shared::Shared;
use crate::stats::Stats;
use crate::tcp::{CONNECTION_CHARGE, Conn, FlowKey, Reject, Tcp, TcpState, Verdict, event};
use crate::udp::{Datagram, UdpSocket};
use crate::util::{FastBuildHasher, FastMap, Key, Slab, Timers, TokenBucket, earliest};
use crate::wire::{ICMP, ICMPV6, IpPacket, TCP, TcpFlags, TcpSegment, UDP, put16, put32, transport_checksum};

/// Refers to a TCP connection of a [`Stack`], until that is closed.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TcpHandle(pub(crate) Key);

/// Refers to a UDP socket of a [`Stack`], until that is closed.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UdpHandle(pub(crate) Key);

impl fmt::Debug for TcpHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TcpHandle({}.{})", self.0.index, self.0.generation)
    }
}

impl fmt::Debug for UdpHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UdpHandle({}.{})", self.0.index, self.0.generation)
    }
}

/// Something that the application may want to react to.
///
/// Several of the same kind become one until they are polled. There is a new one
/// only when something has changed, so do what is possible until there is an
/// [`Error::WouldBlock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Event {
    /// Somebody wants to connect. Decide with [`Tcp::confirm`] or [`Tcp::reject`].
    Incoming(TcpHandle),
    /// A connection is established, whichever side has started it.
    Connected(TcpHandle),
    /// There is data, or the peer has no more.
    Readable(TcpHandle),
    /// There is room again after a [`Tcp::send`] that did not take everything.
    Writable(TcpHandle),
    /// The connection is over. What has arrived can still be read, and
    /// [`Tcp::error`] says why. The handle is valid until [`Tcp::close`].
    Closed(TcpHandle),
    /// There is a datagram, or an error.
    UdpReadable(UdpHandle),
}

/// What to listen on. If there are several, the most specific one counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Endpoint {
    /// Every port of every address.
    Any,
    /// A port of every address, for IPv4 and IPv6.
    Port(u16),
    /// An address and a port. An unspecified address stands for all of its family.
    Addr(SocketAddr),
}

impl Endpoint {
    fn normalized(self) -> Result<Self, Error> {
        match self {
            Endpoint::Any => Ok(self),
            Endpoint::Port(0) => Err(Error::Malformed),
            Endpoint::Port(_) => Ok(self),
            Endpoint::Addr(a) => {
                normalize(a).filter(|a| a.port() != 0).map(Endpoint::Addr).ok_or(Error::Malformed)
            }
        }
    }

    /// What can be meant by an address, the most specific first.
    pub(crate) fn candidates(a: SocketAddr) -> [Endpoint; 4] {
        let wildcard: IpAddr = if a.is_ipv4() { [0, 0, 0, 0].into() } else { [0u16; 8].into() };
        let wildcard = Endpoint::Addr(SocketAddr::new(wildcard, a.port()));
        [Endpoint::Addr(a), wildcard, Endpoint::Port(a.port()), Endpoint::Any]
    }
}

impl From<u16> for Endpoint {
    fn from(port: u16) -> Self {
        Endpoint::Port(port)
    }
}

impl From<SocketAddr> for Endpoint {
    fn from(a: SocketAddr) -> Self {
        Endpoint::Addr(a)
    }
}

/// When a listener answers a SYN.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Accept {
    /// At once.
    #[default]
    Immediate,
    /// After a [`Tcp::confirm`]. There is an [`Event::Incoming`] for each.
    Deferred,
}

/// An address without what would make equal ones differ, unless it is multicast.
pub(crate) fn normalize(a: SocketAddr) -> Option<SocketAddr> {
    let ip = a.ip().to_canonical();
    let broadcast = matches!(ip, IpAddr::V4(ip) if ip.is_broadcast());
    (!ip.is_multicast() && !broadcast).then(|| SocketAddr::new(ip, a.port()))
}

/// Keys that wait for something. Some may be of entries that are gone.
#[derive(Default)]
struct KeyQueue(VecDeque<Key>);

impl KeyQueue {
    fn push<T>(&mut self, key: Key, entries: &Slab<T>) {
        if self.0.len() > 2 * entries.len() + 64 {
            self.0.retain(|&key| entries.get(key).is_some());
        }
        self.0.push_back(key);
    }
}

/// A TCP/IP stack without a device, a clock or a thread.
///
/// It gets packets with [`receive`](Self::receive), hands them out with
/// [`poll_transmit`](Self::poll_transmit), and says with
/// [`next_deadline`](Self::next_deadline) when to call
/// [`poll_timers`](Self::poll_timers). The time is that of the caller. If it goes
/// backwards, it stands still for the stack.
///
/// Calls of any other method can make packets, change the deadline and cause events,
/// so a loop looks like this:
///
/// ```no_run
/// # use lightstack::{Config, Event, Stack};
/// # use std::time::{Duration, Instant};
/// # fn read_packet(_: Option<Duration>) -> Option<Vec<u8>> { None }
/// # fn write_packet(_: &[u8]) {}
/// # let mut stack = Stack::new(Config::default(), Instant::now()).unwrap();
/// loop {
///     let now = Instant::now();
///     stack.poll_timers(now);
///     while let Some(event) = stack.poll_event() {
///         // Relay data.
///     }
///     while let Some(packet) = stack.poll_transmit(now) {
///         write_packet(&packet);
///         stack.recycle(packet);
///     }
///     if let Some(packet) = read_packet(stack.poll_delay(Instant::now())) {
///         let _ = stack.receive(Instant::now(), &packet);
///     }
/// }
/// ```
pub struct Stack {
    pub(crate) sh: Shared,
    pub(crate) conns: Slab<Conn>,
    flows: FastMap<FlowKey, Key>,
    /// The connection of the last segment. The next one is often for the same.
    recent: Option<Key>,
    timers: Timers,
    expired: Vec<u32>,
    pending: usize,
    listeners: FastMap<Endpoint, Accept>,
    /// Connections in TIME-WAIT that belong to nobody, the oldest first.
    time_wait: BTreeMap<u64, Key>,
    time_wait_next: u64,
    events: KeyQueue,
    output_waiters: KeyQueue,
    memory_waiters: KeyQueue,
    cache_deadline: Option<Instant>,
    input: Option<TokenBucket>,
    next_port: u16,
    pub(crate) fragments: Fragments,
    pub(crate) udp: Slab<UdpSocket>,
    pub(crate) udp_bound: FastMap<Endpoint, Key>,
    pub(crate) udp_events: VecDeque<Key>,
    pub(crate) datagrams: VecDeque<Datagram>,
    pub(crate) pings: VecDeque<Ping>,
}

impl fmt::Debug for Stack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stack").field("config", &self.sh.config).field("stats", &self.stats()).finish()
    }
}

impl Stack {
    /// A stack without connections. `now` is any time that is not after that of the
    /// next call.
    pub fn new(config: Config, now: Instant) -> Result<Self, ConfigError> {
        config.validate()?;
        let input = (config.input_packets_per_second > 0).then(|| {
            let burst = config.input_packet_burst;
            let rate = config.input_packets_per_second;
            TokenBucket::new(rate, if burst > 0 { burst } else { rate })
        });
        let mut sh = Shared::new(config, now);
        let next_port = sh.random() as u16;
        let flows = FastMap::with_hasher(FastBuildHasher::new(sh.random()));
        let listeners = FastMap::with_hasher(FastBuildHasher::new(sh.random()));
        let udp_bound = FastMap::with_hasher(FastBuildHasher::new(sh.random()));
        Ok(Stack {
            sh,
            conns: Slab::new(),
            flows,
            recent: None,
            timers: Timers::default(),
            expired: Vec::new(),
            pending: 0,
            listeners,
            time_wait: BTreeMap::new(),
            time_wait_next: 0,
            events: KeyQueue::default(),
            output_waiters: KeyQueue::default(),
            memory_waiters: KeyQueue::default(),
            cache_deadline: None,
            input,
            next_port,
            fragments: Fragments::default(),
            udp: Slab::new(),
            udp_bound,
            udp_events: VecDeque::new(),
            datagrams: VecDeque::new(),
            pings: VecDeque::new(),
        })
    }

    /// What it was made with.
    pub fn config(&self) -> &Config {
        &self.sh.config
    }

    /// What it did, and what it uses.
    pub fn stats(&self) -> Stats {
        Stats {
            connections: self.conns.len(),
            pending_connections: self.pending,
            udp_sockets: self.udp.len(),
            fragment_groups: self.fragments.len(),
            queued_packets: self.sh.out.len(),
            queued_bytes: self.sh.out.bytes(),
            memory: self.sh.mem.used(),
            memory_cached: self.sh.mem.cached(),
            ..self.sh.stats
        }
    }

    pub(crate) fn tick(&mut self, now: Instant) {
        self.sh.now = self.sh.now.max(now);
    }

    // Packets.

    /// Handles an IP packet from the device. It can be larger than the MTU, if the
    /// device has put segments together.
    ///
    /// The error says why a packet was dropped. There is nothing to do about it. That
    /// a segment does not belong to any connection is not an error.
    pub fn receive(&mut self, now: Instant, packet: &[u8]) -> Result<(), Error> {
        self.receive_packet(now, packet, self.sh.config.transport_checksums)
    }

    /// Like [`receive`](Self::receive), for a packet with TCP or UDP checksums that the
    /// device has verified, or that it has not filled in yet.
    pub fn receive_verified(&mut self, now: Instant, packet: &[u8]) -> Result<(), Error> {
        self.receive_packet(now, packet, false)
    }

    fn receive_packet(&mut self, now: Instant, packet: &[u8], verify: bool) -> Result<(), Error> {
        self.tick(now);
        self.sh.stats.packets_in += 1;
        if self.input.as_mut().is_some_and(|bucket| !bucket.take(now)) {
            self.sh.stats.rate_limited += 1;
            return Err(Error::Limit);
        }
        let result = IpPacket::parse(packet).and_then(|p| self.handle(&p, verify));
        match result {
            Ok(()) => {}
            Err(Error::Limit) => self.sh.stats.overload_drops += 1,
            Err(_) => self.sh.stats.invalid += 1,
        }
        self.wake();
        result
    }

    fn handle(&mut self, p: &IpPacket<'_>, verify: bool) -> Result<(), Error> {
        let broadcast = |a| matches!(a, IpAddr::V4(a) if a.is_broadcast());
        for address in [p.src, p.dst] {
            if address.is_unspecified() || address.is_multicast() || broadcast(address) {
                return Err(Error::Unsupported);
            }
        }
        if !self.sh.config.any_ip && !self.is_local(p.dst) {
            return Err(Error::Unsupported);
        }
        if p.fragment.is_some() {
            let Some(whole) = self.fragments.add(&mut self.sh, p)? else { return Ok(()) };
            let p = IpPacket::parse(&whole)?;
            // A fragment of a fragment, or a checksum that nobody can have verified.
            p.validate_transport(self.sh.config.transport_checksums)?;
            return self.dispatch(&p);
        }
        p.validate_transport(verify)?;
        self.dispatch(p)
    }

    fn dispatch(&mut self, p: &IpPacket<'_>) -> Result<(), Error> {
        match p.protocol {
            TCP => self.handle_tcp(p),
            UDP => self.handle_udp(p),
            ICMP | ICMPV6 => self.handle_icmp(p),
            _ => Err(Error::Unsupported),
        }
    }

    pub(crate) fn is_local(&self, address: IpAddr) -> bool {
        self.sh.config.addresses.contains(&address)
    }

    /// The next packet for the device, if there is one. It need not be polled while the
    /// device has no room: the stack keeps a limited number of packets.
    ///
    /// Connections put their data into packets only here, so this can change the
    /// [`next_deadline`](Self::next_deadline).
    pub fn poll_transmit(&mut self, now: Instant) -> Option<OutPacket> {
        self.tick(now);
        let packet = self.next_packet();
        self.wake();
        packet
    }

    /// Adds up to `max` packets to `packets`, and returns how many. This is for devices
    /// that take several at once, with `sendmmsg` for example.
    pub fn poll_transmit_batch(&mut self, now: Instant, max: usize, packets: &mut Vec<OutPacket>) -> usize {
        self.tick(now);
        let before = packets.len();
        while packets.len() - before < max {
            // Connections that wait for room come only after all of this.
            let Some(packet) = self.next_packet() else { break };
            packets.push(packet);
        }
        self.wake();
        packets.len() - before
    }

    fn next_packet(&mut self) -> Option<OutPacket> {
        loop {
            let next = self.sh.out.pop(self.sh.now);
            self.sh.free_dropped();
            match next? {
                Next::Packet(packet) => {
                    self.sh.stats.packets_out += 1;
                    self.sh.mem.forget(packet.buf.len());
                    return Some(packet);
                }
                Next::Turn(key, bytes) => {
                    let Some(c) = self.conns.get_mut(key) else { continue };
                    c.listed.turn = false;
                    self.sh.out.begin_turn(bytes);
                    c.take_turn(&mut self.sh);
                    self.sh.out.end_turn();
                    self.settle(key);
                }
            }
        }
    }

    /// Takes back the memory of a packet that is no longer needed, to use it again.
    pub fn recycle(&mut self, packet: OutPacket) {
        self.sh.mem.adopt(packet.buf);
        self.update_cache_deadline();
    }

    // Time.

    /// When to call [`poll_timers`](Self::poll_timers), if nothing else happens.
    pub fn next_deadline(&self) -> Option<Instant> {
        earliest(earliest(self.timers.next(), self.fragments.deadline()), self.cache_deadline)
    }

    /// How long it is until the [`next_deadline`](Self::next_deadline). This can be the
    /// timeout of a poll.
    pub fn poll_delay(&self, now: Instant) -> Option<Duration> {
        self.next_deadline().map(|at| at.saturating_duration_since(now))
    }

    /// Does what is due. This is cheap if nothing is.
    pub fn poll_timers(&mut self, now: Instant) {
        self.tick(now);
        let now = self.sh.now;
        // Each once: what is due again at once has to wait for the next call.
        let mut expired = std::mem::take(&mut self.expired);
        while let Some(index) = self.timers.expired(now) {
            self.timers.set(index, None);
            expired.push(index);
        }
        for index in expired.drain(..) {
            let key = self.conns.key(index);
            if let Some(c) = self.conns.get_mut(key) {
                c.on_timer(&mut self.sh);
                self.settle(key);
            }
        }
        self.expired = expired;
        self.fragments.expire(&mut self.sh);
        self.sh.mem.expire(now);
        self.wake();
    }

    fn update_cache_deadline(&mut self) {
        self.cache_deadline = self.sh.mem.deadline(self.sh.now);
    }

    // Events.

    /// What has happened, one after the other.
    pub fn poll_event(&mut self) -> Option<Event> {
        while let Some(&key) = self.events.0.front() {
            let Some(c) = self.conns.get_mut(key) else {
                self.events.0.pop_front();
                continue;
            };
            let bit = c.events & c.events.wrapping_neg();
            c.events &= !bit;
            if c.events == 0 {
                c.listed.events = false;
                self.events.0.pop_front();
            }
            let handle = TcpHandle(key);
            return Some(match bit {
                event::INCOMING => Event::Incoming(handle),
                event::CONNECTED => Event::Connected(handle),
                event::READABLE => Event::Readable(handle),
                event::WRITABLE => Event::Writable(handle),
                event::CLOSED => Event::Closed(handle),
                _ => continue,
            });
        }
        while let Some(key) = self.udp_events.pop_front() {
            if let Some(socket) = self.udp.get_mut(key) {
                socket.listed = false;
                return Some(Event::UdpReadable(UdpHandle(key)));
            }
        }
        None
    }

    // TCP.

    /// Accepts connections. Each address, port, or everything, can have one listener.
    pub fn listen(&mut self, on: impl Into<Endpoint>, accept: Accept) -> Result<(), Error> {
        let on = on.into().normalized()?;
        if self.listeners.contains_key(&on) {
            return Err(Error::AddressInUse);
        }
        if self.listeners.len() >= 65_536 {
            return Err(Error::Limit);
        }
        self.listeners.insert(on, accept);
        Ok(())
    }

    /// Stops accepting connections, and returns whether there was such a listener.
    /// Those that it has accepted stay.
    pub fn unlisten(&mut self, on: impl Into<Endpoint>) -> bool {
        on.into().normalized().is_ok_and(|on| self.listeners.remove(&on).is_some())
    }

    /// Connects to `remote`, from `local` or from one of the stack's own addresses. A
    /// port of 0 stands for any. There is an [`Event::Connected`] or an
    /// [`Event::Closed`] later.
    pub fn connect(
        &mut self,
        now: Instant,
        local: Option<SocketAddr>,
        remote: SocketAddr,
    ) -> Result<TcpHandle, Error> {
        self.tick(now);
        let remote = normalize(remote)
            .filter(|a| a.port() != 0 && !a.ip().is_unspecified())
            .ok_or(Error::Malformed)?;
        let local = self.local_addr(local, remote)?;
        let mut key = FlowKey { local, remote };
        if local.port() == 0 {
            key.local.set_port(self.free_port(|stack, port| {
                let local = SocketAddr::new(local.ip(), port);
                !stack.flows.contains_key(&FlowKey { local, remote })
            })?);
        } else if self.flows.contains_key(&key) {
            return Err(Error::AddressInUse);
        }
        if self.pending >= self.sh.config.max_pending_connections || !self.make_room() {
            return Err(Error::Limit);
        }
        let c = Conn::connect(&mut self.sh, key);
        let handle = self.add(c);
        self.wake();
        Ok(TcpHandle(handle))
    }

    /// The address to use for packets to `remote`.
    pub(crate) fn local_addr(
        &self,
        local: Option<SocketAddr>,
        remote: SocketAddr,
    ) -> Result<SocketAddr, Error> {
        let family = |ip: IpAddr| ip.is_ipv4() == remote.is_ipv4();
        let own =
            || self.sh.config.addresses.iter().copied().find(|&ip| family(ip)).ok_or(Error::NoSourceAddress);
        let Some(local) = local else { return Ok(SocketAddr::new(own()?, 0)) };
        let local = normalize(local).ok_or(Error::Malformed)?;
        if local.ip().is_unspecified() {
            return Ok(SocketAddr::new(own()?, local.port()));
        }
        if !family(local.ip()) {
            return Err(Error::Malformed);
        }
        if !self.sh.config.any_ip && !self.is_local(local.ip()) {
            return Err(Error::NoSourceAddress);
        }
        Ok(local)
    }

    pub(crate) fn free_port(&mut self, is_free: impl Fn(&Self, u16) -> bool) -> Result<u16, Error> {
        for _ in 0..16_384 {
            self.next_port = self.next_port.wrapping_add(1);
            let port = 49_152 + self.next_port % 16_384;
            if is_free(self, port) {
                return Ok(port);
            }
        }
        Err(Error::AddressInUse)
    }

    /// A connection, to do something with it at the time `now`.
    pub fn tcp(&mut self, now: Instant, handle: TcpHandle) -> Result<Tcp<'_>, Error> {
        self.tick(now);
        match self.conns.get(handle.0) {
            Some(c) if !c.released => Ok(Tcp { stack: self, handle }),
            _ => Err(Error::InvalidHandle),
        }
    }

    /// The connections that have a handle.
    pub fn tcp_handles(&self) -> impl Iterator<Item = TcpHandle> {
        self.conns.iter().filter(|(_, c)| !c.released).map(|(key, _)| TcpHandle(key))
    }

    /// Reserves a place for a connection. Those in TIME-WAIT only guard against late
    /// packets, so the oldest of them give way.
    fn make_room(&mut self) -> bool {
        loop {
            if self.conns.len() < self.sh.config.max_connections && self.sh.mem.reserve(CONNECTION_CHARGE) {
                return true;
            }
            let Some((_, &key)) = self.time_wait.first_key_value() else { return false };
            if let Some(c) = self.conns.get_mut(key) {
                c.finish(&mut self.sh, None);
            }
            self.settle(key);
        }
    }

    fn add(&mut self, mut c: Conn) -> Key {
        c.listed.pending = true;
        c.listed.flow = true;
        self.pending += 1;
        let flow = c.key;
        let key = self.conns.insert(c);
        self.flows.insert(flow, key);
        self.settle(key);
        key
    }

    fn handle_tcp(&mut self, p: &IpPacket<'_>) -> Result<(), Error> {
        let seg = TcpSegment::parse(p.payload)?;
        if seg.src_port == 0 || seg.dst_port == 0 {
            return Err(Error::Malformed);
        }
        let flow = FlowKey {
            local: SocketAddr::new(p.dst, seg.dst_port),
            remote: SocketAddr::new(p.src, seg.src_port),
        };
        let rst = seg.flags.has(TcpFlags::RST);
        self.sh.stats.resets_received += u64::from(rst);
        let only_syn = seg.flags.has(TcpFlags::SYN) && !rst && !seg.flags.has(TcpFlags::ACK | TcpFlags::FIN);
        let recent =
            self.recent.filter(|&key| self.conns.get(key).is_some_and(|c| c.key == flow && c.listed.flow));
        if let Some(key) = recent.or_else(|| self.flows.get(&flow).copied()) {
            self.recent = Some(key);
            let c = self.conns.get_mut(key).expect("a flow has a connection");
            if !only_syn || !c.yields_to(&seg) {
                let verdict = c.segment(&mut self.sh, &seg);
                self.settle(key);
                if verdict == Verdict::Reset {
                    self.send_reset(p, &seg);
                }
                return Ok(());
            }
            c.finish(&mut self.sh, Some(Error::Reset));
            self.settle(key);
        }
        if rst {
            return Ok(());
        }
        let listener = Endpoint::candidates(flow.local).iter().find_map(|e| self.listeners.get(e)).copied();
        let Some(accept) = listener.filter(|_| only_syn) else {
            self.send_reset(p, &seg);
            return Ok(());
        };
        if self.pending >= self.sh.config.max_pending_connections || !self.make_room() {
            return Err(Error::Limit);
        }
        match Conn::from_syn(&mut self.sh, flow, &seg, accept == Accept::Deferred) {
            Some(c) => {
                self.add(c);
                Ok(())
            }
            None => {
                self.sh.mem.release(CONNECTION_CHARGE);
                Err(Error::Unsupported)
            }
        }
    }

    pub(crate) fn flow(&self, flow: &FlowKey) -> Option<Key> {
        self.flows.get(flow).copied()
    }

    /// Answers a segment that does not belong to anything.
    fn send_reset(&mut self, p: &IpPacket<'_>, seg: &TcpSegment<'_>) {
        let Ok(mut packet) = self.sh.packet(p.dst, p.src, TCP, 20) else { return };
        let b = packet.transport();
        b.fill(0);
        put16(b, 0, seg.dst_port);
        put16(b, 2, seg.src_port);
        b[12] = 5 << 4;
        b[13] = TcpFlags::RST.0;
        if seg.flags.has(TcpFlags::ACK) {
            put32(b, 4, seg.ack);
        } else {
            put32(b, 8, seg.seq.wrapping_add(seg.sequence_len()));
            b[13] |= TcpFlags::ACK.0;
        }
        if self.sh.config.transport_checksums {
            let sum = transport_checksum(p.dst, p.src, TCP, b);
            put16(b, 16, sum);
        }
        if self.sh.send(packet).is_ok() {
            self.sh.stats.resets_sent += 1;
        }
    }

    pub(crate) fn reject(&mut self, key: Key, how: Reject) {
        let c = self.conns.get_mut(key).expect("the caller has checked it");
        let flow = c.key;
        let seq = c.peer_isn();
        if how == Reject::Reset {
            c.abort(&mut self.sh);
        } else {
            c.released = true;
            c.finish(&mut self.sh, None);
        }
        self.settle(key);
        if how == Reject::Unreachable {
            let mut syn = [0; 20];
            put16(&mut syn, 0, flow.remote.port());
            put16(&mut syn, 2, flow.local.port());
            put32(&mut syn, 4, seq);
            syn[12] = 5 << 4;
            syn[13] = TcpFlags::SYN.0;
            self.send_unreachable(flow.remote.ip(), flow.local.ip(), TCP, &syn, false);
        }
        self.wake();
    }

    /// Updates everything that depends on a connection which has changed.
    pub(crate) fn settle(&mut self, key: Key) {
        let Some(c) = self.conns.get_mut(key) else { return };
        if c.listed.pending && !c.is_pending() {
            c.listed.pending = false;
            self.pending -= 1;
        }
        if c.state == TcpState::Closed {
            if c.listed.flow {
                c.listed.flow = false;
                self.flows.remove(&c.key);
            }
            if let Some(place) = c.listed.time_wait.take() {
                self.time_wait.remove(&place);
            }
            self.timers.set(key.index, None);
            if c.released {
                self.conns.remove(key);
                self.sh.mem.release(CONNECTION_CHARGE);
                return;
            }
        } else {
            if c.state == TcpState::TimeWait && c.released && c.listed.time_wait.is_none() {
                self.time_wait_next += 1;
                c.listed.time_wait = Some(self.time_wait_next);
                self.time_wait.insert(self.time_wait_next, key);
            }
            self.timers.set(key.index, c.deadline(&self.sh));
        }
        if c.released {
            c.events = 0;
        }
        let events = c.events != 0 && !std::mem::replace(&mut c.listed.events, c.events != 0);
        let turn = c.turn.filter(|_| !std::mem::replace(&mut c.listed.turn, c.turn.is_some()));
        let turn = turn.map(|bytes| (c.key, bytes));
        let output = c.output_waiting && !std::mem::replace(&mut c.listed.output, c.output_waiting);
        let memory = c.memory_waiting && !std::mem::replace(&mut c.listed.memory, c.memory_waiting);
        if events {
            self.events.push(key, &self.conns);
        }
        if let Some((flow, bytes)) = turn {
            self.sh.out.push_turn(key, flow.local, flow.remote, bytes, self.sh.now);
        }
        if output {
            self.output_waiters.push(key, &self.conns);
        }
        if memory {
            self.memory_waiters.push(key, &self.conns);
        }
    }

    /// Lets connections go on that had to wait for room or memory. Every method that
    /// could have freed some ends with this.
    pub(crate) fn wake(&mut self) {
        self.update_cache_deadline();
        if self.output_waiters.0.is_empty() && self.memory_waiters.0.is_empty() {
            return;
        }
        let config = &self.sh.config;
        let largest = config.mtu.max(config.gso_max_size);
        // A little later than possible, so that each can send more than one packet.
        let ready = |sh: &Shared| {
            (sh.out.len() <= sh.config.queue_packets * 3 / 4 || sh.out.len() == 0)
                && sh.out.has_capacity(largest)
                && sh.mem.can_alloc(largest + sh.config.headroom)
        };
        for _ in 0..self.output_waiters.0.len() {
            if !ready(&self.sh) {
                break;
            }
            let Some(key) = self.output_waiters.0.pop_front() else { break };
            if let Some(c) = self.conns.get_mut(key) {
                c.listed.output = false;
                c.output_waiting = false;
                c.on_timer(&mut self.sh);
                self.settle(key);
            }
        }
        while !self.memory_waiters.0.is_empty() && self.sh.mem.fits(2 * HEADROOM) {
            let Some(key) = self.memory_waiters.0.pop_front() else { break };
            if let Some(c) = self.conns.get_mut(key) {
                c.listed.memory = false;
                c.memory_waiting = false;
                c.check_writable(&self.sh);
                self.settle(key);
            }
        }
        self.update_cache_deadline();
    }
}
