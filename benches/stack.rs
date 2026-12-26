//! What the stack costs, without a device or a network: two stacks, back to back.
//!
//! ```text
//! cargo bench
//! ```

mod common;

use std::hint::black_box;
use std::time::{Duration, Instant};

use common::{period, rate};
use lightstack::congestion::CongestionControl;
use lightstack::{Accept, Config, Endpoint, Event, LossRecovery, Reject, Scheduler, Stack, TcpHandle};

struct Pair {
    client: Stack,
    server: Stack,
    now: Instant,
}

impl Pair {
    fn new(config: Config) -> Self {
        let now = Instant::now();
        let stack = |address: &str| {
            let addresses = vec![address.parse().unwrap()];
            Stack::new(Config { addresses, ..config.clone() }, now).unwrap()
        };
        Pair { client: stack("10.0.0.1"), server: stack("10.0.0.2"), now }
    }

    /// Exchanges packets until there are none. This takes 10 µs of simulated time, or
    /// more if nobody can go on without a timer.
    fn settle(&mut self) {
        self.now += Duration::from_micros(10);
        let now = self.now;
        while deliver(now, &mut self.client, &mut self.server)
            | deliver(now, &mut self.server, &mut self.client)
        {}
        self.client.poll_timers(self.now);
        self.server.poll_timers(self.now);
    }

    fn skip_to_timer(&mut self) {
        let next = [self.client.next_deadline(), self.server.next_deadline()];
        self.now = next.into_iter().flatten().min().unwrap_or(self.now).max(self.now);
    }

    fn connect(&mut self) -> (TcpHandle, TcpHandle) {
        let client = self.client.connect(self.now, None, "10.0.0.2:80".parse().unwrap()).unwrap();
        self.settle();
        while self.client.poll_event().is_some() {}
        let mut server = None;
        while let Some(event) = self.server.poll_event() {
            if let Event::Connected(handle) = event {
                server = Some(handle);
            }
        }
        (client, server.unwrap())
    }
}

/// Moves packets, and returns whether there were any.
fn deliver(now: Instant, from: &mut Stack, to: &mut Stack) -> bool {
    let mut any = false;
    while let Some(packet) = from.poll_transmit(now) {
        any = true;
        to.receive_verified(now, &packet).unwrap();
        from.recycle(packet);
    }
    any
}

fn bulk(time: Duration, name: &str, config: Config) {
    let mut pair = Pair::new(config);
    pair.server.listen(80, Accept::Immediate).unwrap();
    let (client, server) = pair.connect();
    let data = vec![7; 1 << 16];
    let mut buf = vec![0; 1 << 16];
    let bytes = rate(time, || {
        let mut tcp = pair.client.tcp(pair.now, client).unwrap();
        while tcp.send(&data).is_ok() {}
        pair.settle();
        let mut received = 0;
        let mut tcp = pair.server.tcp(pair.now, server).unwrap();
        while let Ok(n) = tcp.recv(&mut buf) {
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
    let mut pair = Pair::new(Config::default());
    pair.server.listen(80, Accept::Immediate).unwrap();
    let (client, server) = pair.connect();
    let mut buf = [0; 100];
    let count = rate(time, || {
        pair.client.tcp(pair.now, client).unwrap().send(&[1; 100]).unwrap();
        pair.settle();
        let mut tcp = pair.server.tcp(pair.now, server).unwrap();
        let n = tcp.recv(&mut buf).unwrap();
        tcp.send(&buf[..n]).unwrap();
        pair.settle();
        black_box(pair.client.tcp(pair.now, client).unwrap().recv(&mut buf).unwrap());
        1
    });
    println!("{:<44} {:>8.2} µs", "request and answer of 100 bytes", 1e6 / count);
}

fn open_and_close(time: Duration) {
    let config = Config { time_wait: Duration::from_millis(1), ..Config::default() };
    let mut pair = Pair::new(config);
    pair.server.listen(80, Accept::Immediate).unwrap();
    let count = rate(time, || {
        let (client, server) = pair.connect();
        pair.client.tcp(pair.now, client).unwrap().close();
        pair.settle();
        pair.server.tcp(pair.now, server).unwrap().close();
        pair.settle();
        1
    });
    println!("{:<44} {:>8.0} /s", "connections, opened and closed", count);
}

/// One packet of one of many connections, with the others idle.
fn many(time: Duration, connections: usize) {
    let mut pair = Pair::new(Config::default());
    pair.server.listen(80, Accept::Immediate).unwrap();
    let handles: Vec<_> = (0..connections).map(|_| pair.connect()).collect();
    let (mut buf, mut i) = ([0; 100], 0);
    let count = rate(time, || {
        i = (i + connections / 2 + 1) % connections;
        let (client, server) = handles[i];
        pair.client.tcp(pair.now, client).unwrap().send(&[1; 100]).unwrap();
        pair.settle();
        black_box(pair.server.tcp(pair.now, server).unwrap().recv(&mut buf).unwrap());
        1
    });
    println!("{:<44} {:>8.2} µs", format!("100 bytes on one of {connections} connections"), 1e6 / count);
}

fn rejections(time: Duration) {
    let mut pair = Pair::new(Config { any_ip: true, ..Config::default() });
    pair.server.listen(Endpoint::Any, Accept::Deferred).unwrap();
    let count = rate(time, || {
        let client = pair.client.connect(pair.now, None, "192.0.2.1:80".parse().unwrap()).unwrap();
        pair.settle();
        while let Some(event) = pair.server.poll_event() {
            if let Event::Incoming(handle) = event {
                pair.server.tcp(pair.now, handle).unwrap().reject(Reject::Reset).unwrap();
            }
        }
        pair.settle();
        pair.client.tcp(pair.now, client).unwrap().close();
        1
    });
    println!("{:<44} {:>8.0} /s", "deferred connections, rejected", count);
}

fn datagrams(time: Duration) {
    let mut pair = Pair::new(Config { any_ip: true, forward_udp: true, ..Config::default() });
    let (from, to) = ("10.0.0.1:1000".parse().unwrap(), "192.0.2.1:53".parse().unwrap());
    let count = rate(time, || {
        for _ in 0..32 {
            pair.client.send_udp(pair.now, from, to, &[1; 1400]).unwrap();
        }
        pair.settle();
        std::iter::from_fn(|| pair.server.poll_datagram()).count() as u64
    });
    println!("{:<44} {:>8.2} million/s", "forwarded datagrams of 1400 bytes", count / 1e6);
}

fn main() {
    let (time, connections) = period();
    // The checksums are computed, but the other side does not verify them.
    let config = |mtu| Config { mtu, max_receive_buffer: 1 << 20, ..Config::default() };
    bulk(time, "TCP, MTU 1500", config(1500));
    bulk(time, "TCP, MTU 15000", config(15_000));
    let without = Config { transport_checksums: false, ..config(15_000) };
    bulk(time, "TCP, MTU 15000, without checksums", without);
    bulk(time, "TCP, MTU 1500, with GSO", Config { gso_max_size: 65_535, ..config(1500) });
    round_trips(time);
    connections.into_iter().for_each(|n| many(time, n));
    open_and_close(time);
    datagrams(time);

    println!("\nWhat smoltcp does not have:");
    for mtu in [1500, 15_000] {
        let bbr = Config { congestion_control: CongestionControl::Bbr, ..config(mtu) };
        let rack = Config { loss_recovery: LossRecovery::RackTlp, ..config(mtu) };
        let both = Config { loss_recovery: LossRecovery::RackTlp, ..bbr.clone() };
        bulk(time, &format!("TCP, MTU {mtu}, BBR"), bbr);
        bulk(time, &format!("TCP, MTU {mtu}, RACK-TLP"), rack);
        bulk(time, &format!("TCP, MTU {mtu}, BBR and RACK-TLP"), both);
        let fair = Config { scheduler: Scheduler::Fair, ..config(mtu) };
        bulk(time, &format!("TCP, MTU {mtu}, fair scheduler"), fair);
    }
    rejections(time);
}
