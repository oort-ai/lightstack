//! A network in which time is only a number, and packets by hand.
#![allow(dead_code)]

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use lightstack::wire::{IpPacket, SackBlock, TcpFlags, TcpSegment, checksum, transport_checksum};
use lightstack::{Accept, Config, Error, Event, Stack, TcpHandle};

pub const MS: Duration = Duration::from_millis(1);
pub const SECOND: Duration = Duration::from_secs(1);

pub fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

pub fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// SplitMix64.
pub struct Random(pub u64);

impl Random {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    pub fn chance(&mut self, p: f64) -> bool {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64 <= p && p > 0.0
    }
}

// Packets.

/// Puts an IP header in front of something.
pub fn ip_packet(src: IpAddr, dst: IpAddr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    let mut b = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let mut b = vec![0x45, 0, 0, 0, 0, 7, 0x40, 0, 64, protocol, 0, 0];
            b[2..4].copy_from_slice(&(20 + payload.len() as u16).to_be_bytes());
            b.extend(s.octets());
            b.extend(d.octets());
            let sum = checksum(&b);
            b[10..12].copy_from_slice(&sum.to_be_bytes());
            b
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut b = vec![0x60, 0, 0, 0, 0, 0, protocol, 64];
            b[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
            b.extend(s.octets());
            b.extend(d.octets());
            b
        }
        _ => panic!("mixed families"),
    };
    b.extend(payload);
    b
}

pub fn udp_packet(src: SocketAddr, dst: SocketAddr, data: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend(src.port().to_be_bytes());
    b.extend(dst.port().to_be_bytes());
    b.extend((8 + data.len() as u16).to_be_bytes());
    b.extend([0, 0]);
    b.extend(data);
    let sum = transport_checksum(src.ip(), dst.ip(), 17, &b);
    b[6..8].copy_from_slice(&sum.to_be_bytes());
    ip_packet(src.ip(), dst.ip(), 17, &b)
}

/// Everything about a TCP segment, for one that is sent, and one that arrives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seg {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub seq: u32,
    pub ack: u32,
    pub flags: TcpFlags,
    pub window: u16,
    pub options: Vec<u8>,
    pub data: Vec<u8>,
}

impl Seg {
    pub fn build(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(self.src.port().to_be_bytes());
        b.extend(self.dst.port().to_be_bytes());
        b.extend(self.seq.to_be_bytes());
        b.extend(self.ack.to_be_bytes());
        let options = self.options.len().next_multiple_of(4);
        b.extend([(((20 + options) / 4) << 4) as u8, self.flags.0]);
        b.extend(self.window.to_be_bytes());
        b.extend([0; 4]);
        b.extend(&self.options);
        b.resize(20 + options, 0);
        b.extend(&self.data);
        let sum = transport_checksum(self.src.ip(), self.dst.ip(), 6, &b);
        b[16..18].copy_from_slice(&sum.to_be_bytes());
        ip_packet(self.src.ip(), self.dst.ip(), 6, &b)
    }

    /// Parses a packet, of which the checksums must be right.
    pub fn parse(b: &[u8]) -> Option<Seg> {
        let p = IpPacket::parse(b).expect("the stack makes valid packets");
        assert_eq!(p.data.len(), b.len());
        if p.protocol != 6 {
            return None;
        }
        assert_eq!(transport_checksum(p.src, p.dst, 6, p.payload), 0, "wrong TCP checksum");
        let t = TcpSegment::parse(p.payload).unwrap();
        let header = p.payload.len() - t.payload.len();
        Some(Seg {
            src: SocketAddr::new(p.src, t.src_port),
            dst: SocketAddr::new(p.dst, t.dst_port),
            seq: t.seq,
            ack: t.ack,
            flags: t.flags,
            window: t.window,
            options: p.payload[20..header].to_vec(),
            data: t.payload.to_vec(),
        })
    }

    pub fn parsed_options(&self) -> lightstack::wire::TcpOptions {
        lightstack::wire::TcpOptions::parse(&self.options).unwrap()
    }

    pub fn sack(&self) -> Vec<(u32, u32)> {
        self.parsed_options().sack_blocks().iter().map(|b| (b.start, b.end)).collect()
    }

    pub fn has(&self, flags: TcpFlags) -> bool {
        self.flags.0 & flags.0 == flags.0
    }
}

pub fn sack_option(blocks: &[(u32, u32)]) -> Vec<u8> {
    let mut b = vec![1, 1, 5, 2 + 8 * blocks.len() as u8];
    for (start, end) in blocks {
        b.extend(start.to_be_bytes());
        b.extend(end.to_be_bytes());
    }
    b
}

pub fn mss_option(mss: u16) -> Vec<u8> {
    let [a, b] = mss.to_be_bytes();
    vec![2, 4, a, b]
}

pub fn events(stack: &mut Stack) -> Vec<Event> {
    std::iter::from_fn(|| stack.poll_event()).collect()
}

/// A stack, and a peer that is played by the test.
pub struct Peer {
    pub stack: Stack,
    pub now: Instant,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    /// The next sequence number of the peer, and what it acknowledges.
    pub seq: u32,
    pub ack: u32,
    pub window: u16,
}

pub const PEER_ISN: u32 = 1000;

impl Peer {
    pub fn new(config: Config) -> Self {
        Self::with_addresses(config, "192.0.2.1:80", "192.0.2.2:4000")
    }

    pub fn with_addresses(mut config: Config, local: &str, remote: &str) -> Self {
        config.addresses.push(addr(local).ip());
        config.seed.get_or_insert(1);
        let now = Instant::now();
        let mut stack = Stack::new(config, now).unwrap();
        stack.listen(80, Accept::Immediate).unwrap();
        let (local, remote) = (addr(local), addr(remote));
        Peer { stack, now, local, remote, seq: PEER_ISN, ack: 0, window: 65_535 }
    }

    /// One that is connected, after a handshake with these options.
    pub fn connected(config: Config, options: &[u8]) -> (Self, TcpHandle) {
        let mut p = Self::new(config);
        let handle = p.handshake(options);
        (p, handle)
    }

    pub fn handshake(&mut self, options: &[u8]) -> TcpHandle {
        self.send(Seg { options: options.to_vec(), ..self.seg(TcpFlags::SYN) });
        let answer = self.recv_one();
        assert!(answer.has(TcpFlags::SYN | TcpFlags::ACK), "{answer:?}");
        assert_eq!(answer.ack, self.seq.wrapping_add(1));
        self.seq = self.seq.wrapping_add(1);
        self.ack = answer.seq.wrapping_add(1);
        self.send(self.seg(TcpFlags::ACK));
        match events(&mut self.stack)[..] {
            [Event::Connected(handle)] => handle,
            ref other => panic!("{other:?}"),
        }
    }

    /// A segment as the peer would send it now.
    pub fn seg(&self, flags: TcpFlags) -> Seg {
        Seg {
            src: self.remote,
            dst: self.local,
            seq: self.seq,
            ack: if flags.has(TcpFlags::ACK) { self.ack } else { 0 },
            flags,
            window: self.window,
            options: Vec::new(),
            data: Vec::new(),
        }
    }

    pub fn send(&mut self, seg: Seg) {
        self.stack.receive(self.now, &seg.build()).unwrap();
    }

    pub fn send_ack(&mut self, ack: u32, options: Vec<u8>) {
        self.send(Seg { ack, options, ..self.seg(TcpFlags::ACK) });
    }

    /// Sends data at an offset from the next sequence number.
    pub fn send_data(&mut self, offset: u32, data: &[u8]) {
        let seg = self.seg(TcpFlags::ACK);
        self.send(Seg { seq: self.seq.wrapping_add(offset), data: data.to_vec(), ..seg });
    }

    pub fn packets(&mut self) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| self.stack.poll_transmit(self.now)).map(|p| p.to_vec()).collect()
    }

    pub fn recv(&mut self) -> Vec<Seg> {
        self.packets().iter().filter_map(|b| Seg::parse(b)).collect()
    }

    pub fn recv_one(&mut self) -> Seg {
        let mut segs = self.recv();
        assert_eq!(segs.len(), 1, "{segs:#?}");
        segs.remove(0)
    }

    pub fn write(&mut self, handle: TcpHandle, data: &[u8]) {
        assert_eq!(self.stack.tcp(self.now, handle).unwrap().send(data), Ok(data.len()));
    }

    pub fn read(&mut self, handle: TcpHandle) -> Result<Vec<u8>, Error> {
        let mut buf = vec![0; 1 << 20];
        let n = self.stack.tcp(self.now, handle).unwrap().recv(&mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Lets time pass, with all the timers, and returns what was sent then.
    pub fn wait(&mut self, time: Duration) -> Vec<Seg> {
        let end = self.now + time;
        let mut sent = Vec::new();
        for _ in 0..100_000 {
            let next = self.stack.next_deadline().filter(|&at| at <= end);
            self.now = next.unwrap_or(end).max(self.now);
            self.stack.poll_timers(self.now);
            sent.extend(self.recv());
            if next.is_none() {
                return sent;
            }
        }
        panic!("the timers never come to rest");
    }
}

// The simulated network.

/// One direction of a path.
#[derive(Clone, Copy, Debug)]
pub struct Path {
    pub delay: Duration,
    /// Up to how much longer a packet takes, which can reorder them.
    pub jitter: Duration,
    pub loss: f64,
    pub duplicate: f64,
    /// Bytes per second.
    pub rate: Option<u64>,
    /// How many bytes wait at most before a slow link.
    pub queue: usize,
}

impl Default for Path {
    fn default() -> Self {
        Path { delay: 5 * MS, jitter: Duration::ZERO, loss: 0.0, duplicate: 0.0, rate: None, queue: 1 << 20 }
    }
}

struct Link {
    path: Path,
    busy_until: Instant,
    pub dropped: u64,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Arrival {
    at: Instant,
    order: u64,
    host: usize,
    packet: Vec<u8>,
}

/// Hosts behind one link: the first one is on the far side, and all others here.
pub struct Net {
    pub now: Instant,
    pub start: Instant,
    pub hosts: Vec<Stack>,
    links: [Link; 2],
    arrivals: BinaryHeap<Reverse<Arrival>>,
    order: u64,
    random: Random,
    pub packets: u64,
}

impl Net {
    /// The host `i` has the addresses 10.0.0.i+1 and fd00::i+1.
    pub fn new(configs: Vec<Config>, path: Path, seed: u64) -> Self {
        let now = Instant::now();
        let hosts = configs.into_iter().enumerate().map(|(i, mut config)| {
            config.addresses = vec![host_v4(i), host_v6(i)];
            config.seed = Some(seed + i as u64);
            Stack::new(config, now).unwrap()
        });
        let link = || Link { path, busy_until: now, dropped: 0 };
        Net {
            now,
            start: now,
            hosts: hosts.collect(),
            links: [link(), link()],
            arrivals: BinaryHeap::new(),
            order: 0,
            random: Random(seed),
            packets: 0,
        }
    }

    pub fn set_path(&mut self, to_first: bool, path: Path) {
        self.links[usize::from(!to_first)].path = path;
    }

    pub fn elapsed(&self) -> Duration {
        self.now - self.start
    }

    pub fn dropped(&self) -> u64 {
        self.links.iter().map(|link| link.dropped).sum()
    }

    /// Puts what the hosts send onto the link.
    pub fn flush(&mut self) {
        for from in 0..self.hosts.len() {
            while let Some(packet) = self.hosts[from].poll_transmit(self.now) {
                self.packets += 1;
                let parsed = IpPacket::parse(&packet).unwrap();
                let host = (0..self.hosts.len())
                    .find(|&i| parsed.dst == host_v4(i) || parsed.dst == host_v6(i))
                    .unwrap_or(0);
                let bytes = packet.to_vec();
                self.hosts[from].recycle(packet);
                self.transmit(host, bytes);
            }
        }
    }

    fn transmit(&mut self, host: usize, packet: Vec<u8>) {
        let link = &mut self.links[usize::from(host != 0)];
        let path = link.path;
        let mut at = self.now;
        if let Some(rate) = path.rate {
            let waiting = link.busy_until.saturating_duration_since(self.now);
            if waiting.as_secs_f64() * rate as f64 + packet.len() as f64 > path.queue as f64 {
                link.dropped += 1;
                return;
            }
            let time = Duration::from_secs_f64(packet.len() as f64 / rate as f64);
            link.busy_until = link.busy_until.max(self.now) + time;
            at = link.busy_until;
        }
        if self.random.chance(path.loss) {
            link.dropped += 1;
            return;
        }
        let copies = if self.random.chance(path.duplicate) { 2 } else { 1 };
        for _ in 0..copies {
            let jitter = path.jitter.as_nanos() as u64;
            let extra = if jitter > 0 { self.random.below(jitter) } else { 0 };
            self.order += 1;
            self.arrivals.push(Reverse(Arrival {
                at: at + path.delay + Duration::from_nanos(extra),
                order: self.order,
                host,
                packet: packet.clone(),
            }));
        }
    }

    /// Goes to the next moment at which something happens, but not beyond `end`.
    /// Returns whether there was one.
    pub fn step(&mut self, end: Instant) -> bool {
        self.flush();
        let arrival = self.arrivals.peek().map(|a| a.0.at);
        let timer = self.hosts.iter().filter_map(|host| host.next_deadline()).min();
        let Some(next) = arrival.into_iter().chain(timer).min().filter(|&at| at <= end) else {
            self.now = end;
            return false;
        };
        self.now = self.now.max(next);
        while let Some(Reverse(a)) = self.arrivals.peek()
            && a.at <= self.now
        {
            let Reverse(a) = self.arrivals.pop().unwrap();
            let _ = self.hosts[a.host].receive(self.now, &a.packet);
        }
        for host in &mut self.hosts {
            if host.next_deadline().is_some_and(|at| at <= self.now) {
                host.poll_timers(self.now);
            }
        }
        self.flush();
        true
    }

    /// Lets time pass until `done`, which must happen within `limit`.
    pub fn run(&mut self, limit: Duration, mut done: impl FnMut(&mut Net) -> bool) {
        let end = self.now + limit;
        while !done(self) {
            assert!(self.step(end) || done(self), "not done after {limit:?}");
        }
    }

    pub fn run_for(&mut self, time: Duration) {
        let end = self.now + time;
        while self.step(end) {}
    }

    /// Connects a host to the first one, and returns both ends.
    pub fn connect(&mut self, from: usize, port: u16) -> (TcpHandle, TcpHandle) {
        self.connect_to(from, SocketAddr::new(host_v4(0), port))
    }

    pub fn connect_to(&mut self, from: usize, remote: SocketAddr) -> (TcpHandle, TcpHandle) {
        let _ = self.hosts[0].listen(remote.port(), Accept::Immediate);
        let client = self.hosts[from].connect(self.now, None, remote).unwrap();
        let mut ends = (false, None);
        self.run(60 * SECOND, |net| {
            for event in events(&mut net.hosts[from]) {
                ends.0 |= event == Event::Connected(client);
            }
            for event in events(&mut net.hosts[0]) {
                if let Event::Connected(handle) = event {
                    ends.1 = Some(handle);
                }
            }
            ends.0 && ends.1.is_some()
        });
        (client, ends.1.unwrap())
    }
}

pub fn host_v4(i: usize) -> IpAddr {
    IpAddr::from([10, 0, 0, i as u8 + 1])
}

pub fn host_v6(i: usize) -> IpAddr {
    IpAddr::from([0xfd00, 0, 0, 0, 0, 0, 0, i as u16 + 1])
}

/// Bytes that show where they belong.
pub fn pattern(at: usize) -> u8 {
    (at.wrapping_mul(2_654_435_761) >> 11) as u8
}

/// Sends data through a connection and checks what comes out.
pub struct Transfer {
    pub from: (usize, TcpHandle),
    pub to: (usize, TcpHandle),
    pub total: usize,
    pub sent: usize,
    pub received: usize,
    pub closed: bool,
    pub done_at: Option<Instant>,
}

impl Transfer {
    pub fn new(from: (usize, TcpHandle), to: (usize, TcpHandle), total: usize) -> Self {
        Transfer { from, to, total, sent: 0, received: 0, closed: false, done_at: None }
    }

    /// Does what is possible, and returns whether everything has arrived.
    pub fn poll(&mut self, net: &mut Net) -> bool {
        if self.done_at.is_some() {
            return true;
        }
        let mut tcp = net.hosts[self.from.0].tcp(net.now, self.from.1).unwrap();
        while self.sent < self.total {
            // Asks for one more byte than there is room for, to be told when there is more.
            let len = (self.total - self.sent).min(tcp.send_capacity() + 1).min(65_536);
            let chunk: Vec<u8> = (self.sent..self.sent + len).map(pattern).collect();
            match tcp.send(&chunk) {
                Ok(n) => self.sent += n,
                Err(Error::WouldBlock) => break,
                Err(e) => panic!("send after {}: {e}", self.sent),
            }
        }
        if self.sent == self.total && !self.closed {
            tcp.shutdown_write();
            self.closed = true;
        }
        let mut tcp = net.hosts[self.to.0].tcp(net.now, self.to.1).unwrap();
        let mut buf = [0; 65_536];
        loop {
            match tcp.recv(&mut buf) {
                Ok(0) => {
                    assert_eq!(self.received, self.total);
                    self.done_at = Some(net.now);
                    return true;
                }
                Ok(n) => {
                    for (i, &b) in buf[..n].iter().enumerate() {
                        assert_eq!(b, pattern(self.received + i), "at {}", self.received + i);
                    }
                    self.received += n;
                }
                Err(Error::WouldBlock) => return false,
                Err(e) => panic!("recv after {}: {e}", self.received),
            }
        }
    }
}

/// Transfers data from the second host to the first, and returns how long it took.
pub fn transfer(net: &mut Net, total: usize, limit: Duration) -> Duration {
    let (client, server) = net.connect(1, 80);
    let start = net.now;
    let mut t = Transfer::new((1, client), (0, server), total);
    net.run(limit, |net| t.poll(net));
    t.done_at.unwrap() - start
}

pub fn block(start: u32, end: u32) -> SackBlock {
    SackBlock { start, end }
}
