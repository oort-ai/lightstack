//! The same as in `stack.rs`, as far as that is possible, with two stacks of smoltcp.
//!
//! ```text
//! cargo bench --bench smoltcp
//! ```
//!
//! What is the same: one thread, the sizes of the packets, the data and the buffers,
//! CUBIC, delayed acknowledgements for every second segment, checksums that are
//! computed but not verified for TCP and UDP, and packets whose memory is used again.
//! Of smoltcp, only the features that this needs are compiled in, and IPv6.

mod common;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::hint::black_box;
use std::num::NonZeroUsize;
use std::rc::Rc;
use std::time::Duration;

use common::{period, rate};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::{Duration as SmolDuration, Instant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};

#[derive(Clone, Copy)]
struct Options {
    mtu: usize,
    checksums: bool,
    gso: bool,
    buffer: usize,
}

const OPTIONS: Options = Options { mtu: 1500, checksums: true, gso: false, buffer: 1 << 20 };

/// How many packets wait for the device at most. That is few, so that they stay in the
/// caches. With only one, large packets are faster still, and small ones slower.
const QUEUE: usize = 16;

/// Packets in memory of a fixed size, which need not be cleared to be used again.
type Packet = (Box<[u8]>, usize);
/// The memory that was used last comes first, since it is still in the caches.
type Pool = Rc<RefCell<Vec<Box<[u8]>>>>;

struct Queues {
    options: Options,
    incoming: VecDeque<Packet>,
    outgoing: VecDeque<Packet>,
    pool: Pool,
}

struct Incoming(Packet, Pool);
struct Outgoing<'a> {
    size: usize,
    pool: Pool,
    queue: &'a mut VecDeque<Packet>,
}

impl RxToken for Incoming {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        let result = f(&self.0.0[..self.0.1]);
        self.1.borrow_mut().push(self.0.0);
        result
    }
}

impl TxToken for Outgoing<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let spare = self.pool.borrow_mut().pop();
        let mut buf = spare.unwrap_or_else(|| vec![0; self.size].into());
        let result = f(&mut buf[..len]);
        self.queue.push_back((buf, len));
        result
    }
}

impl Queues {
    fn outgoing(&mut self) -> Outgoing<'_> {
        let size = if self.options.gso { 65_535 } else { self.options.mtu };
        Outgoing { size, pool: self.pool.clone(), queue: &mut self.outgoing }
    }
}

impl Device for Queues {
    type RxToken<'a> = Incoming;
    type TxToken<'a> = Outgoing<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Incoming, Outgoing<'_>)> {
        let packet = self.incoming.pop_front()?;
        Some((Incoming(packet, self.pool.clone()), self.outgoing()))
    }

    fn transmit(&mut self, _: Instant) -> Option<Outgoing<'_>> {
        (self.outgoing.len() < QUEUE).then(|| self.outgoing())
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.options.mtu;
        let checksum = if self.options.checksums { Checksum::Tx } else { Checksum::None };
        (caps.checksum.tcp, caps.checksum.udp) = (checksum, checksum);
        if self.options.gso {
            // The device would complete the checksums, too.
            caps.segmentation.tcpv4 = NonZeroUsize::new(65_535);
        }
        caps
    }
}

struct Stack {
    interface: Interface,
    sockets: SocketSet<'static>,
    device: Queues,
}

impl Stack {
    fn new(address: IpAddress, options: Options, pool: &Pool) -> Self {
        let (incoming, outgoing) = (VecDeque::new(), VecDeque::new());
        let mut device = Queues { options, incoming, outgoing, pool: pool.clone() };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 1;
        let mut interface = Interface::new(config, &mut device, Instant::ZERO);
        interface.update_ip_addrs(|a| a.push(IpCidr::new(address, 24)).unwrap());
        Stack { interface, sockets: SocketSet::new(Vec::new()), device }
    }

    /// Handles what came in, and returns whether something was sent to the other side.
    fn poll(&mut self, now: Instant, to: &mut Queues) -> bool {
        self.interface.poll(now, &mut self.device, &mut self.sockets);
        let sent = !self.device.outgoing.is_empty();
        to.incoming.append(&mut self.device.outgoing);
        sent
    }

    fn add_tcp(&mut self) -> SocketHandle {
        let buffer = || tcp::SocketBuffer::new(vec![0; self.device.options.buffer]);
        let mut socket = tcp::Socket::new(buffer(), buffer());
        socket.set_congestion_control(tcp::CongestionControl::Cubic);
        socket.set_nagle_enabled(false);
        socket.set_ack_delay(Some(SmolDuration::from_millis(20)));
        self.sockets.add(socket)
    }

    fn tcp(&mut self, handle: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut(handle)
    }
}

const SERVER: IpAddress = IpAddress::v4(10, 0, 0, 2);

struct Pair {
    client: Stack,
    server: Stack,
    now: Instant,
    port: u16,
}

impl Pair {
    fn new(options: Options) -> Self {
        let pool = Pool::default();
        let client = Stack::new(IpAddress::v4(10, 0, 0, 1), options, &pool);
        Pair { client, server: Stack::new(SERVER, options, &pool), now: Instant::ZERO, port: 10_000 }
    }

    /// Exchanges packets until there are none.
    fn settle(&mut self) {
        self.now += SmolDuration::from_micros(10);
        // Nobody is polled in vain: only who has got something, or may have more to send.
        let (mut client, mut server) = (true, true);
        while client || server {
            if client {
                client = self.client.poll(self.now, &mut self.server.device);
                server |= client;
            }
            if server {
                server = self.server.poll(self.now, &mut self.client.device);
                client |= server;
            }
        }
    }

    fn skip_to_timer(&mut self) {
        let next = [&mut self.client, &mut self.server]
            .map(|stack| stack.interface.poll_at(self.now, &stack.sockets));
        self.now = next.into_iter().flatten().min().unwrap_or(self.now).max(self.now);
    }

    fn open(&mut self, client: SocketHandle, server: SocketHandle) {
        self.server.tcp(server).listen(80).unwrap();
        self.port = if self.port == 60_000 { 10_000 } else { self.port + 1 };
        let context = self.client.interface.context();
        let socket = self.client.sockets.get_mut::<tcp::Socket>(client);
        socket.connect(context, IpEndpoint::new(SERVER, 80), self.port).unwrap();
        self.settle();
        assert_eq!(self.client.tcp(client).state(), tcp::State::Established);
        assert_eq!(self.server.tcp(server).state(), tcp::State::Established);
    }

    fn connect(&mut self) -> (SocketHandle, SocketHandle) {
        let (client, server) = (self.client.add_tcp(), self.server.add_tcp());
        self.open(client, server);
        (client, server)
    }
}

fn bulk(time: Duration, name: &str, options: Options) {
    let mut pair = Pair::new(options);
    let (client, server) = pair.connect();
    let data = vec![7; 1 << 16];
    let mut buf = vec![0; 1 << 16];
    let bytes = rate(time, || {
        let tcp = pair.client.tcp(client);
        while tcp.send_slice(&data).unwrap() > 0 {}
        pair.settle();
        let mut received = 0;
        let tcp = pair.server.tcp(server);
        while let Ok(n @ 1..) = tcp.recv_slice(&mut buf) {
            received += n as u64;
        }
        if received == 0 {
            pair.skip_to_timer();
        }
        received
    });
    println!("{name:<44} {:>8.1} Gbit/s", bytes * 8.0 / 1e9);
}

fn round_trips(time: Duration) {
    let mut pair = Pair::new(OPTIONS);
    let (client, server) = pair.connect();
    let mut buf = [0; 100];
    let count = rate(time, || {
        pair.client.tcp(client).send_slice(&[1; 100]).unwrap();
        pair.settle();
        let tcp = pair.server.tcp(server);
        let n = tcp.recv_slice(&mut buf).unwrap();
        tcp.send_slice(&buf[..n]).unwrap();
        pair.settle();
        assert_eq!(black_box(pair.client.tcp(client).recv_slice(&mut buf)), Ok(100));
        1
    });
    println!("{:<44} {:>8.2} µs", "request and answer of 100 bytes", 1e6 / count);
}

/// One packet of one of many connections, with the others idle.
fn many(time: Duration, connections: usize) {
    let mut pair = Pair::new(Options { buffer: 4096, ..OPTIONS });
    let handles: Vec<_> = (0..connections).map(|_| pair.connect()).collect();
    let (mut buf, mut i) = ([0; 100], 0);
    let count = rate(time, || {
        i = (i + connections / 2 + 1) % connections;
        let (client, server) = handles[i];
        pair.client.tcp(client).send_slice(&[1; 100]).unwrap();
        pair.settle();
        assert_eq!(black_box(pair.server.tcp(server).recv_slice(&mut buf)), Ok(100));
        1
    });
    println!("{:<44} {:>8.2} µs", format!("100 bytes on one of {connections} connections"), 1e6 / count);
}

/// The same two sockets again and again, which costs less than new ones.
fn open_and_close(time: Duration) {
    let mut pair = Pair::new(Options { buffer: 1 << 16, ..OPTIONS });
    let (client, server) = (pair.client.add_tcp(), pair.server.add_tcp());
    let count = rate(time, || {
        pair.open(client, server);
        pair.client.tcp(client).close();
        pair.settle();
        pair.server.tcp(server).close();
        pair.settle();
        // TIME-WAIT is always 10 seconds, but of simulated time.
        pair.now += SmolDuration::from_secs(10);
        pair.client.poll(pair.now, &mut pair.server.device);
        1
    });
    println!("{:<44} {:>8.0} /s", "connections, opened and closed", count);
}

fn datagrams(time: Duration) {
    let mut pair = Pair::new(OPTIONS);
    let bind = |stack: &mut Stack, port: u16| {
        let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; 1 << 17]);
        let mut socket = udp::Socket::new(buffer(), buffer());
        socket.bind(port).unwrap();
        stack.sockets.add(socket)
    };
    let (client, server) = (bind(&mut pair.client, 1000), bind(&mut pair.server, 53));
    let count = rate(time, || {
        let socket = pair.client.sockets.get_mut::<udp::Socket>(client);
        for _ in 0..32 {
            socket.send_slice(&[1; 1400], IpEndpoint::new(SERVER, 53)).unwrap();
        }
        pair.settle();
        let socket = pair.server.sockets.get_mut::<udp::Socket>(server);
        std::iter::from_fn(|| socket.recv().ok().map(|(data, _)| black_box(data.len()))).count() as u64
    });
    println!("{:<44} {:>8.2} million/s", "datagrams of 1400 bytes", count / 1e6);
}

fn main() {
    let (time, connections) = period();
    bulk(time, "TCP, MTU 1500", OPTIONS);
    let large = Options { mtu: 15_000, ..OPTIONS };
    bulk(time, "TCP, MTU 15000", large);
    bulk(time, "TCP, MTU 15000, without checksums", Options { checksums: false, ..large });
    bulk(time, "TCP, MTU 1500, with GSO", Options { gso: true, checksums: false, ..OPTIONS });
    round_trips(time);
    connections.into_iter().for_each(|n| many(time, n));
    open_and_close(time);
    datagrams(time);
}
