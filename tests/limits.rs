//! What a peer that does not behave can cost.

mod common;

use common::*;
use lightstack::congestion::CongestionControl;
use lightstack::wire::{IpPacket, TcpFlags as F, TcpSegment, checksum, transport_checksum};
use lightstack::{Accept, Config, Endpoint, Error, Event, LossRecovery, Scheduler, Stack, TcpState};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

fn stack(config: Config) -> (Stack, Instant) {
    let now = Instant::now();
    let addresses = vec![ip("192.0.2.1"), ip("2001:db8::1")];
    (Stack::new(Config { addresses, seed: Some(1), ..config }, now).unwrap(), now)
}

fn drain(s: &mut Stack, now: Instant) {
    while s.poll_transmit(now).is_some() {}
}

fn syn(from: u32) -> Vec<u8> {
    let src = SocketAddr::from(([198, 18, (from >> 8) as u8, from as u8], 1000 + (from >> 16) as u16));
    let dst = addr("192.0.2.1:80");
    Seg { src, dst, seq: from, ack: 0, flags: F::SYN, window: 1000, options: vec![], data: vec![] }.build()
}

#[test]
fn syn_floods() {
    for accept in [Accept::Immediate, Accept::Deferred] {
        let config = Config { max_pending_connections: 100, memory_limit: 4 << 20, ..Config::default() };
        let (mut s, mut now) = stack(config);
        s.listen(80, accept).unwrap();
        for i in 0..20_000 {
            let _ = s.receive(now, &syn(i));
            assert!(s.stats().pending_connections <= 100 && s.stats().memory <= 4 << 20);
        }
        assert_eq!(s.stats().connections, 100);
        assert!(s.stats().overload_drops > 0);
        // It ends by itself, whether or not anybody looks at the packets or events.
        while let Some(at) = s.next_deadline() {
            now = now.max(at);
            s.poll_timers(now);
            drain(&mut s, now);
        }
        assert_eq!(s.stats().pending_connections, 0);
        for event in events(&mut s) {
            if let Event::Closed(handle) = event {
                s.tcp(now, handle).unwrap().close();
            }
        }
        assert_eq!((s.stats().connections, s.stats().memory), (0, s.stats().memory_cached), "{accept:?}");
        s.receive(now, &syn(1)).unwrap();
        assert_eq!(s.stats().pending_connections, 1);
    }
}

#[test]
fn a_thousand_connections_leave_nothing_behind() {
    let config = Config { any_ip: true, max_connections: 1000, time_wait: SECOND, ..Config::default() };
    let mut net = Net::new(vec![config.clone(), config], Path::default(), 5);
    let mut handles = Vec::new();
    for round in 0..3 {
        for _ in 0..1000 {
            handles.push(net.connect(1, 80));
        }
        assert_eq!(net.hosts[0].stats().connections, 1000);
        assert_eq!(net.hosts[1].connect(net.now, None, addr("10.0.0.1:80")), Err(Error::Limit));
        for (client, server) in handles.drain(..) {
            net.hosts[1].tcp(net.now, client).unwrap().send(&[round; 3000]).unwrap();
            net.hosts[1].tcp(net.now, client).unwrap().close();
            net.run(SECOND, |net| {
                let mut tcp = net.hosts[0].tcp(net.now, server).unwrap();
                let mut buf = [0; 5000];
                while tcp.recv(&mut buf).is_ok_and(|n| n > 0) {}
                tcp.state() == TcpState::CloseWait
            });
            net.hosts[0].tcp(net.now, server).unwrap().close();
        }
        net.run_for(5 * SECOND);
        for host in &net.hosts {
            let stats = host.stats();
            assert_eq!((stats.connections, stats.memory), (0, stats.memory_cached));
        }
    }
    // What is only cached is given back, too.
    net.run_for(120 * SECOND);
    assert!(net.hosts.iter().all(|host| host.stats().memory == 0 && host.next_deadline().is_none()));
}

#[test]
fn memory_is_shared_by_everything() {
    let limit = 2 << 20;
    let config = Config {
        memory_limit: limit,
        send_buffer: 1 << 20,
        max_receive_buffer: 1 << 20,
        receive_buffer: 1 << 20,
        forward_udp: true,
        ..Config::default()
    };
    // Nobody reads, everybody writes, and there are holes everywhere.
    let (mut p, first) = Peer::connected(config, &[4, 2, 1, 3, 3, 7]);
    let mut handles = vec![(p.remote, p.seq, p.ack, first)];
    for port in 1..20 {
        p.remote.set_port(5000 + port);
        p.stack.poll_timers(p.now);
        let handle = p.handshake(&[4, 2, 1, 3, 3, 7]);
        handles.push((p.remote, p.seq, p.ack, handle));
    }
    for round in 0..200u32 {
        for &(remote, seq, ack, handle) in &handles {
            (p.remote, p.seq, p.ack) = (remote, seq, ack);
            let _ = p.stack.tcp(p.now, handle).unwrap().send(&[1; 10_000]);
            p.send_data(1 + round * 2800, &[2; 1400]);
            p.send_data(1 + (199 - round) * 2801, &[2; 1400]);
            let datagram = udp_packet(remote, addr("192.0.2.1:9"), &[3; 1400]);
            let _ = p.stack.receive(p.now, &datagram);
            let used = p.stack.stats().memory;
            assert!(used <= limit, "{used} bytes");
        }
        p.packets();
        p.now += MS;
    }
    assert!(p.stack.stats().overload_drops > 0);
    // Everybody is still served when there is room again.
    while p.stack.poll_datagram().is_some() {}
    let (remote, seq, ack, handle) = handles.pop().unwrap();
    for (_, _, _, handle) in handles {
        p.stack.tcp(p.now, handle).unwrap().abort();
    }
    p.packets();
    (p.remote, p.seq, p.ack) = (remote, seq, ack);
    p.send_data(0, &[7; 1000]);
    let data = p.read(handle).unwrap();
    assert!(data.len() >= 1000 && data[0] == 7);
    p.stack.tcp(p.now, handle).unwrap().abort();
    p.packets();
    assert_eq!(p.stack.stats().memory, p.stack.stats().memory_cached);
}

#[test]
fn writers_wait_for_memory() {
    let config = Config { memory_limit: 1 << 20, send_buffer: 900_000, ..Config::default() };
    let (mut p, a) = Peer::connected(config, &[]);
    let taken = p.stack.tcp(p.now, a).unwrap().send(&[1; 900_000]).unwrap();
    p.packets();
    p.remote.set_port(4001);
    let b = p.handshake(&[]);
    let result = p.stack.tcp(p.now, b).unwrap().send(&[1; 900_000]);
    assert!(taken < 900_000 || result != Ok(900_000));
    p.packets();
    events(&mut p.stack);
    let _ = p.stack.tcp(p.now, b).unwrap().send(&[1; 900_000]);
    p.stack.tcp(p.now, a).unwrap().abort();
    assert_eq!(events(&mut p.stack), [Event::Writable(b)]);
    assert!(p.stack.tcp(p.now, b).unwrap().send(&[1; 100_000]).unwrap() > 0);
}

#[test]
fn holes_are_limited() {
    let (mut p, handle) = Peer::connected(Config::default(), &[4, 2]);
    for i in 0..1000 {
        p.send_data(1 + 2 * i, b"x");
        assert!(p.stack.stats().memory < 200_000);
        p.packets();
    }
    p.send_data(0, &[b'y'; 2000]);
    assert_eq!(p.read(handle).unwrap().len(), 2000);
    p.packets();
}

#[test]
fn a_full_queue_stops_the_connections_but_not_forever() {
    for scheduler in [Scheduler::Fifo, Scheduler::Fair] {
        let config = Config { queue_packets: 4, scheduler, ..Config::default() };
        let (mut p, handle) = Peer::connected(config, &mss_option(1000));
        p.write(handle, &[1; 100_000]);
        assert!(p.stack.stats().queued_packets >= 3);
        let mut received = 0;
        while received < 100_000 {
            let sent = p.recv();
            assert!(!sent.is_empty(), "stuck at {received}");
            for seg in sent {
                if seg.seq == p.ack {
                    received += seg.data.len();
                    p.ack += seg.data.len() as u32;
                }
            }
            p.now += MS;
            p.send_ack(p.ack, vec![]);
            assert!(p.stack.stats().queued_packets <= 4);
        }
        assert_eq!(p.stack.stats().retransmissions, 0);
    }
}

/// Data is not put into packets long before the device takes them.
#[test]
fn data_waits_in_the_connection() {
    for scheduler in [Scheduler::Fifo, Scheduler::Fair] {
        let config = Config { scheduler, ..Config::default() };
        let (mut p, a) = Peer::connected(config, &mss_option(1000));
        let (seq, ack) = (p.seq, p.ack);
        p.remote.set_port(4001);
        let b = p.handshake(&mss_option(1000));
        p.write(a, &[1; 10_000]);
        let queued = p.stack.stats().queued_packets;
        assert!(queued > 0);
        p.write(b, &[2; 10_000]);
        assert_eq!(p.stack.stats().queued_packets, queued);
        // So the packets acknowledge what has come in the meantime.
        p.send_data(0, &[3; 500]);
        let sent = p.recv();
        let of = |data: u8| sent.iter().filter(move |s| s.data.first() == Some(&data));
        assert_eq!((of(1).count(), of(2).count()), (10, 10));
        assert!(of(2).all(|s| s.ack == p.seq.wrapping_add(500)));
        assert_eq!(p.stack.poll_delay(p.now).map(|d| d > Duration::ZERO), Some(true));

        // And what was aborted is not sent.
        p.ack = p.ack.wrapping_add(10_000);
        p.send_ack(p.ack, vec![]);
        p.remote.set_port(4000);
        (p.seq, p.ack) = (seq, ack.wrapping_add(10_000));
        p.send_ack(p.ack, vec![]);
        p.write(a, &[1; 5000]);
        p.write(b, &[2; 5000]);
        p.stack.tcp(p.now, b).unwrap().abort();
        let sent = p.recv();
        assert_eq!(sent.iter().filter(|s| s.data.first() == Some(&1)).count(), 5);
        assert!(sent.iter().all(|s| s.data.first() != Some(&2)));
        assert_eq!(sent.iter().filter(|s| s.has(F::RST)).count(), 1);
    }
}

#[test]
fn packets_can_be_taken_in_batches() {
    let config = Config { queue_packets: 8, ..Config::default() };
    let (mut p, handle) = Peer::connected(config, &mss_option(1000));
    p.write(handle, &[1; 10_000]);
    let mut packets = Vec::new();
    assert_eq!(p.stack.poll_transmit_batch(p.now, 3, &mut packets), 3);
    assert_eq!(p.stack.poll_transmit_batch(p.now, 0, &mut packets), 0);
    // What did not fit into the queue follows.
    assert_eq!(p.stack.poll_transmit_batch(p.now, 100, &mut packets), 7);
    assert_eq!(p.stack.poll_transmit_batch(p.now, 100, &mut packets), 0);
    let bytes = packets.iter().map(|packet| Seg::parse(packet).unwrap().data.len());
    assert_eq!(bytes.sum::<usize>(), 10_000);
}

#[test]
fn input_is_limited() {
    let config = Config { input_packets_per_second: 100, input_packet_burst: 10, ..Config::default() };
    let (mut s, mut now) = stack(config);
    s.bind_udp(9, None).unwrap();
    let packet = udp_packet(addr("192.0.2.2:1"), addr("192.0.2.1:9"), b"");
    let taken = (0..1000).filter(|_| s.receive(now, &packet).is_ok()).count();
    assert_eq!((taken, s.stats().rate_limited), (10, 990));
    now += 50 * MS;
    assert_eq!((0..1000).filter(|_| s.receive(now, &packet).is_ok()).count(), 5);
}

/// Whatever comes, there must be no panic, no packet that is wrong, no more memory than
/// allowed, and an end. `FUZZ_SEEDS` can ask for more of it.
#[test]
fn nonsense() {
    let seeds = std::env::var("FUZZ_SEEDS").ok().and_then(|n| n.parse().ok()).unwrap_or(60);
    let mut states = std::collections::HashMap::new();
    for seed in 0..seeds {
        let mut random = Random(seed);
        let limit = 1 << 20;
        let config = Config {
            any_ip: seed % 2 == 0,
            forward_udp: seed % 3 == 0,
            forward_ping: seed % 5 == 0,
            timestamps: seed % 7 < 3,
            gso_max_size: if seed % 4 == 0 { 60_000 } else { 0 },
            scheduler: if seed % 2 == 0 { Scheduler::Fair } else { Scheduler::Fifo },
            transport_checksums: seed % 8 != 1,
            loss_recovery: if seed % 4 < 2 { LossRecovery::RackTlp } else { LossRecovery::Classic },
            congestion_control: [CongestionControl::Bbr, CongestionControl::Cubic, CongestionControl::Reno]
                [seed as usize / 4 % 3]
                .clone(),
            memory_limit: limit,
            send_buffer: 100_000,
            max_connections: 20,
            mtu: [1280, 1500, 15_000][seed as usize % 3],
            time_wait: SECOND,
            ..Config::default()
        };
        let mtu = config.mtu;
        let (mut s, mut now) = stack(config);
        s.listen(Endpoint::Any, if seed % 2 == 0 { Accept::Deferred } else { Accept::Immediate }).unwrap();
        s.bind_udp(53, None).unwrap();
        let mut recorded: Vec<Vec<u8>> = Vec::new();
        for _ in 0..4000 {
            let (mut src, mut dst) = (addr("192.0.2.2:1000"), addr("192.0.2.1:80"));
            if random.chance(0.3) {
                (src, dst) = (addr("[2001:db8::2]:1000"), addr("[2001:db8::1]:80"));
            }
            src.set_port(1000 + random.below(4) as u16);
            // The answers show which numbers would fit.
            let last = recorded.iter().rev().find_map(|p| {
                let p = IpPacket::parse(p).unwrap();
                let t = TcpSegment::parse(p.payload).ok().filter(|_| p.protocol == 6)?;
                let next = t.seq.wrapping_add(t.payload.len() as u32);
                (p.dst == src.ip() && t.dst_port == src.port()).then_some((t.ack, next))
            });
            let near = |random: &mut Random, at: u32| match random.below(4) {
                0 | 1 => at,
                2 => at.wrapping_add(random.below(5000) as u32).wrapping_sub(1000),
                _ => random.below(1 << 32) as u32,
            };
            let (seq, ack) = last.unwrap_or((1, 1));
            let flags = [F::SYN, F::ACK, F::ACK, F::ACK, F::ACK | F::FIN, F::RST, F::SYN | F::ACK]
                [random.below(7) as usize];
            let mut options: Vec<u8> = match random.below(5) {
                0 => sack_option(&[(ack, ack.wrapping_add(random.below(3000) as u32))]),
                1 => (0..4 * random.below(10)).map(|_| random.below(12) as u8).collect(),
                2 => mss_option(random.below(65_536) as u16),
                _ => vec![],
            };
            options.truncate(40);
            let len = if random.chance(0.5) { random.below(1200) as usize } else { 0 };
            let window = random.below(65_536) as u16;
            let (seq, ack) = (near(&mut random, seq), near(&mut random, ack));
            let seg = Seg { src, dst, seq, ack, flags, window, options, data: vec![1; len] };
            let mut packet = match random.below(10) {
                0 => udp_packet(
                    src,
                    addr(if src.is_ipv4() { "192.0.2.1:53" } else { "[2001:db8::1]:53" }),
                    &seg.data,
                ),
                1 if !recorded.is_empty() => {
                    // An error about something that was really sent, or the packet itself.
                    let i = random.below(recorded.len() as u64) as usize;
                    let quoted = &recorded[i][..recorded[i].len().min(200)];
                    let mut b = vec![3, 4, 0, 0, 0, 0, 0, 0];
                    b[6..8].copy_from_slice(&(random.below(1500) as u16).to_be_bytes());
                    b.extend(quoted);
                    let sum = checksum(&b);
                    b[2..4].copy_from_slice(&sum.to_be_bytes());
                    ip_packet(ip("192.0.2.2"), ip("192.0.2.1"), 1, &b)
                }
                _ => seg.build(),
            };
            if random.chance(0.2) {
                for _ in 0..random.below(4) {
                    let i = random.below(packet.len() as u64) as usize;
                    packet[i] ^= 1 << random.below(8);
                }
                packet.truncate(packet.len() - random.below(packet.len() as u64 / 4) as usize);
            }
            let _ = s.receive_verified(now, &packet);
            let _ = s.receive(now, &packet);
            for event in events(&mut s) {
                match event {
                    Event::Incoming(h) if random.chance(0.8) => s.tcp(now, h).unwrap().confirm().unwrap(),
                    Event::Closed(h) => s.tcp(now, h).unwrap().close(),
                    _ => {}
                }
            }
            let handles: Vec<_> = s.tcp_handles().collect();
            if !handles.is_empty() {
                let handle = handles[random.below(handles.len() as u64) as usize];
                if let Ok(mut tcp) = s.tcp(now, handle) {
                    *states.entry(format!("{:?}", tcp.state())).or_insert(0) += 1;
                    match random.below(12) {
                        0..=4 => drop(tcp.send(&vec![2; random.below(30_000) as usize])),
                        5..=8 => drop(tcp.recv(&mut [0; 3000])),
                        9 => tcp.shutdown_write(),
                        10 if random.chance(0.2) => tcp.close(),
                        11 if random.chance(0.1) => tcp.abort(),
                        _ => {}
                    }
                }
            }
            while random.chance(0.8)
                && let Some(packet) = s.poll_transmit(now)
            {
                let parsed = IpPacket::parse(&packet).unwrap();
                assert!(packet.len() <= mtu || packet.gso_size().is_some());
                assert!(
                    parsed.fragment.is_some()
                        || packet.gso_size().is_some()
                        || seed % 8 == 1
                        || parsed.protocol == 1
                        || transport_checksum(parsed.src, parsed.dst, parsed.protocol, parsed.payload) == 0
                );
                recorded.push(packet.to_vec());
                s.recycle(packet);
            }
            recorded.drain(..recorded.len().saturating_sub(30));
            if random.chance(0.3) {
                now += std::time::Duration::from_micros(random.below(200_000));
            }
            s.poll_timers(now);
            assert!(s.stats().memory <= limit);
            assert!(s.stats().connections <= 20);
        }
        // Once it is over, everything ends.
        for handle in s.tcp_handles().collect::<Vec<_>>() {
            if let Ok(tcp) = s.tcp(now, handle) {
                tcp.close();
            }
        }
        while s.poll_datagram().is_some() || s.poll_ping().is_some() {}
        for _ in 0..100_000 {
            drain(&mut s, now);
            events(&mut s);
            let Some(at) = s.next_deadline() else { break };
            now = now.max(at);
            s.poll_timers(now);
        }
        assert_eq!((s.stats().connections, s.next_deadline()), (0, None), "seed {seed}");
        assert!(s.stats().memory < 200_000, "only the socket has something");
    }
    println!("{states:?}");
    for state in ["Pending", "SynReceived", "Established", "FinWait1", "FinWait2", "CloseWait", "LastAck"] {
        assert!(states.contains_key(state), "nothing was {state}");
    }
}
