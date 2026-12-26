//! UDP, ICMP, fragments, IPv6 and the packets themselves.

mod common;

use common::*;
use lightstack::wire::{IpPacket, TcpFlags as F, TcpSegment, checksum, transport_checksum};
use lightstack::{Config, Datagram, Endpoint, Error, Event, PingReply, Stack};
use std::time::Instant;

const FAMILIES: [(&str, &str, &str); 2] = [
    ("192.0.2.1:53", "192.0.2.2:999", "198.51.100.1:7"),
    ("[2001:db8::1]:53", "[2001:db8::2]:999", "[2001:db8:9::1]:7"),
];

fn stack(config: Config) -> (Stack, Instant) {
    let now = Instant::now();
    let addresses = vec![ip("192.0.2.1"), ip("2001:db8::1")];
    (Stack::new(Config { addresses, seed: Some(1), ..config }, now).unwrap(), now)
}

fn sent(s: &mut Stack, now: Instant) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| s.poll_transmit(now)).map(|p| p.to_vec()).collect()
}

/// Checks the only packet that was sent, and returns its protocol and payload.
fn sent_one(s: &mut Stack, now: Instant) -> (u8, Vec<u8>) {
    let packets = sent(s, now);
    assert_eq!(packets.len(), 1, "{packets:?}");
    let p = IpPacket::parse(&packets[0]).unwrap();
    let sum = if p.protocol == 1 {
        checksum(p.payload)
    } else {
        transport_checksum(p.src, p.dst, p.protocol, p.payload)
    };
    assert_eq!(sum, 0);
    (p.protocol, p.payload.to_vec())
}

fn echo(src: &str, dst: &str, len: usize) -> Vec<u8> {
    let (src, dst) = (addr(src).ip(), addr(dst).ip());
    let mut b = vec![if src.is_ipv4() { 8 } else { 128 }, 0, 0, 0, 0, 5, 0, 6];
    b.extend((0..len).map(pattern));
    let sum = if src.is_ipv4() { checksum(&b) } else { transport_checksum(src, dst, 58, &b) };
    b[2..4].copy_from_slice(&sum.to_be_bytes());
    ip_packet(src, dst, if src.is_ipv4() { 1 } else { 58 }, &b)
}

/// Splits a packet, as a router would.
fn fragments(packet: &[u8], size: usize) -> Vec<Vec<u8>> {
    let p = IpPacket::parse(packet).unwrap();
    let count = p.payload.len().div_ceil(size);
    let parts = p.payload.chunks(size).enumerate().map(|(i, part)| {
        let more = i + 1 < count;
        if p.src.is_ipv4() {
            let mut b = ip_packet(p.src, p.dst, p.protocol, part);
            let field = (i * size / 8) as u16 | if more { 0x2000 } else { 0 };
            b[6..8].copy_from_slice(&field.to_be_bytes());
            b[10..12].fill(0);
            let sum = checksum(&b[..20]);
            b[10..12].copy_from_slice(&sum.to_be_bytes());
            b
        } else {
            let mut b = vec![p.protocol, 0];
            b.extend(((i * size) as u16 | u16::from(more)).to_be_bytes());
            b.extend(77u32.to_be_bytes());
            b.extend(part);
            ip_packet(p.src, p.dst, 44, &b)
        }
    });
    parts.collect()
}

#[test]
fn udp_sockets() {
    for (local, remote, _) in FAMILIES {
        let (mut s, now) = stack(Config::default());
        let socket = s.bind_udp(addr(local), None).unwrap();
        assert_eq!(s.bind_udp(addr(local), None), Err(Error::AddressInUse));
        s.receive(now, &udp_packet(addr(remote), addr(local), b"query")).unwrap();
        s.receive(now, &udp_packet(addr(remote), addr(local), b"")).unwrap();
        assert_eq!(events(&mut s), [Event::UdpReadable(socket)]);
        let d = s.udp_recv(socket).unwrap();
        assert_eq!(d, Datagram { src: addr(remote), dst: addr(local), payload: b"query".to_vec() });
        assert_eq!(s.udp_recv(socket).unwrap().payload, b"");
        assert_eq!(s.udp_recv(socket), Err(Error::WouldBlock));
        s.udp_send(now, socket, Some(d.src), b"answer").unwrap();
        let packets = sent(&mut s, now);
        assert_eq!(packets.len(), 1);
        // The identification is up to the stack.
        let skip = if addr(local).is_ipv4() { 20 } else { 0 };
        assert_eq!(packets[0][skip..], udp_packet(addr(local), addr(remote), b"answer")[skip..]);
        assert_eq!(s.udp_send(now, socket, None, b""), Err(Error::Malformed));
        s.udp_close(socket).unwrap();
        assert_eq!(s.udp_recv(socket), Err(Error::InvalidHandle));
        assert_eq!(s.stats().memory, s.stats().memory_cached);
    }
}

#[test]
fn udp_ports_for_both_families() {
    let (mut s, now) = stack(Config::default());
    let both = s.bind_udp(53, None).unwrap();
    let v6 = s.bind_udp(addr("[::]:53"), None).unwrap();
    for ((local, remote, _), socket) in FAMILIES.into_iter().zip([both, v6]) {
        s.receive(now, &udp_packet(addr(remote), addr(local), b"x")).unwrap();
        assert_eq!(events(&mut s), [Event::UdpReadable(socket)]);
        s.udp_send(now, both, Some(addr(remote)), b"y").unwrap();
        assert_eq!(sent_one(&mut s, now).1[8..], *b"y");
    }
    let any = s.bind_udp(addr("0.0.0.0:0"), None).unwrap();
    let Endpoint::Addr(a) = s.udp_local(any).unwrap() else { panic!() };
    assert!(a.port() >= 49_152);
    let any = s.bind_udp(0, None).unwrap();
    assert!(matches!(s.udp_local(any), Ok(Endpoint::Port(49_152..))));
}

#[test]
fn connected_udp_sockets_get_errors() {
    for (local, remote, other) in FAMILIES {
        let (mut s, now) = stack(Config::default());
        let socket = s.bind_udp(addr(local), Some(addr(remote))).unwrap();
        assert!(s.receive(now, &udp_packet(addr(other), addr(local), b"x")).is_err());
        s.udp_send(now, socket, None, b"anybody there?").unwrap();
        let packet = sent(&mut s, now).remove(0);
        // Another stack answers that there is nobody.
        let addresses = vec![addr(remote).ip()];
        let mut peer = Stack::new(Config { addresses, ..Config::default() }, now).unwrap();
        peer.receive(now, &packet).unwrap();
        let answer = sent(&mut peer, now).remove(0);
        assert!(s.receive(now, &answer).is_ok());
        assert_eq!(events(&mut s), [Event::UdpReadable(socket)]);
        assert_eq!(s.udp_recv(socket), Err(Error::Refused));
        assert_eq!(s.udp_recv(socket), Err(Error::WouldBlock));
    }
}

#[test]
fn udp_can_be_forwarded() {
    for (_, remote, other) in FAMILIES {
        let config = Config { any_ip: true, forward_udp: true, mtu: 1500, ..Config::default() };
        let (mut s, now) = stack(config);
        let payload: Vec<u8> = (0..5000).map(pattern).collect();
        let packet = udp_packet(addr(remote), addr(other), &payload);
        for fragment in fragments(&packet, 1400) {
            s.receive(now, &fragment).unwrap();
        }
        let d = s.poll_datagram().unwrap();
        assert_eq!((d.src, d.dst, &d.payload), (addr(remote), addr(other), &payload));
        assert!(s.poll_datagram().is_none());
        s.reject_datagram(now, &d);
        let (protocol, icmp) = sent_one(&mut s, now);
        let expected = if d.src.is_ipv4() { (1, [3, 3]) } else { (58, [1, 4]) };
        assert_eq!((protocol, [icmp[0], icmp[1]]), expected);

        // The answer comes from where the datagram went.
        s.send_udp(now, d.dst, d.src, &payload).unwrap();
        let packets = sent(&mut s, now);
        assert_eq!(packets.len(), 4);
        assert!(packets.iter().all(|p| p.len() <= 1500));
        let addresses = vec![d.src.ip()];
        let config = Config { addresses, forward_udp: true, ..Config::default() };
        let mut peer = Stack::new(config, now).unwrap();
        for packet in packets.iter().rev() {
            peer.receive(now, packet).unwrap();
        }
        assert_eq!(peer.poll_datagram().unwrap().payload, payload);
        assert_eq!(s.send_udp(now, d.dst, d.src, &[0; 65_530]), Err(Error::TooLarge));
        assert_eq!(s.stats().memory, s.stats().memory_cached);
    }
}

#[test]
fn pings() {
    for (local, remote, other) in FAMILIES {
        let config = Config { any_ip: true, forward_ping: true, ..Config::default() };
        let (mut s, now) = stack(config);
        for len in [0, 56, 4000] {
            let request = echo(remote, local, len);
            for part in if len > 1000 { fragments(&request, 1200) } else { vec![request.clone()] } {
                s.receive(now, &part).unwrap();
            }
            let packets = sent(&mut s, now);
            if packets.len() == 1 {
                let answer = IpPacket::parse(&packets[0]).unwrap();
                assert_eq!((answer.src, answer.dst), (addr(local).ip(), addr(remote).ip()));
                assert_eq!(answer.payload[0], if answer.src.is_ipv4() { 0 } else { 129 });
                assert!(answer.payload[8..].iter().enumerate().all(|(i, &b)| b == pattern(i)));
            } else {
                assert_eq!(packets.len(), 3);
            }
        }
        // Somebody else can answer for others.
        s.receive(now, &echo(remote, other, 5)).unwrap();
        assert!(sent(&mut s, now).is_empty());
        let ping = s.poll_ping().unwrap();
        assert_eq!((ping.src(), ping.dst()), (addr(remote).ip(), addr(other).ip()));
        assert_eq!((ping.ident(), ping.sequence(), ping.payload().len()), (5, 6, 5));
        s.reply_ping(now, &ping, PingReply::Echo).unwrap();
        assert!(matches!(sent_one(&mut s, now).1[0], 0 | 129));
        s.reply_ping(now, &ping, PingReply::Unreachable).unwrap();
        assert!(matches!(sent_one(&mut s, now).1[..2], [3, 1] | [1, 3]));
        assert_eq!(s.stats().memory, s.stats().memory_cached);
    }
}

#[test]
fn icmp_is_limited() {
    let (mut s, mut now) = stack(Config { icmp_per_second: 10, ..Config::default() });
    let mut answers = 0;
    for _ in 0..1000 {
        let _ = s.receive(now, &udp_packet(addr("192.0.2.2:1"), addr("192.0.2.1:2"), b"x"));
        let _ = s.receive(now, &echo("192.0.2.2:1", "192.0.2.1:1", 5));
        answers += sent(&mut s, now).len();
        now += MS;
    }
    assert!((19..=21).contains(&answers), "{answers}");
    // Errors never cause errors.
    now += SECOND;
    let port = udp_packet(addr("192.0.2.2:1"), addr("192.0.2.1:2"), b"x");
    s.receive(now, &port).unwrap();
    let error = sent(&mut s, now).remove(0);
    let p = IpPacket::parse(&error).unwrap();
    s.receive(now, &ip_packet(p.dst, p.src, 1, p.payload)).unwrap();
    assert!(sent(&mut s, now).is_empty());
}

#[test]
fn fragments_are_limited() {
    let config = Config { forward_udp: true, max_fragment_groups: 4, ..Config::default() };
    let (mut s, mut now) = stack(config);
    let (local, remote) = (addr("192.0.2.1:1"), addr("192.0.2.2:2"));
    let parts = |id: u8| {
        let mut parts = fragments(&udp_packet(remote, local, &[id; 100]), 40);
        for part in &mut parts {
            part[4] = id;
            part[10..12].fill(0);
            let sum = checksum(&part[..20]);
            part[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        parts
    };
    // In any order, with duplicates.
    let p = parts(1);
    for i in [2, 0, 0, 2, 1] {
        s.receive(now, &p[i]).unwrap();
    }
    assert_eq!(s.poll_datagram().unwrap().payload, [1; 100]);
    assert_eq!(s.stats().fragment_groups, 0);

    // An overlap spoils everything.
    let p = parts(2);
    s.receive(now, &p[0]).unwrap();
    let mut bad = p[0].clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(s.receive(now, &bad), Err(Error::Malformed));
    assert!(s.receive(now, &p[1]).is_err() && s.receive(now, &p[2]).is_err());
    assert!(s.poll_datagram().is_none());

    // The oldest have to go.
    for id in 10..20 {
        s.receive(now, &parts(id)[0]).unwrap();
        assert!(s.stats().fragment_groups <= 4);
    }
    now += 29 * SECOND;
    let p = parts(19);
    s.receive(now, &p[1]).unwrap();
    s.receive(now, &p[2]).unwrap();
    assert_eq!(s.poll_datagram().unwrap().payload, [19; 100]);
    assert_eq!(s.next_deadline(), s.next_deadline().min(Some(now + SECOND)));
    now += SECOND;
    s.poll_timers(now);
    assert_eq!(s.stats().fragment_groups, 0);
    assert_eq!(s.stats().memory, s.stats().memory_cached);
}

#[test]
fn packets_for_others_and_damaged_ones() {
    let (mut s, now) = stack(Config::default());
    let good = udp_packet(addr("192.0.2.2:1"), addr("192.0.2.1:2"), b"xyz");
    s.receive(now, &good).unwrap();
    assert_eq!(sent(&mut s, now).len(), 1);
    let mut bad = good.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(s.receive(now, &bad), Err(Error::Checksum));
    assert_eq!(s.receive_verified(now, &bad), Ok(()));
    sent(&mut s, now);
    for (src, dst) in [
        ("192.0.2.2:1", "192.0.2.3:2"),
        ("0.0.0.0:1", "192.0.2.1:2"),
        ("224.0.0.1:1", "192.0.2.1:2"),
        ("255.255.255.255:1", "192.0.2.1:2"),
        ("192.0.2.2:1", "255.255.255.255:2"),
    ] {
        let packet = udp_packet(addr(src), addr(dst), b"xyz");
        assert_eq!(s.receive(now, &packet), Err(Error::Unsupported), "{src} to {dst}");
    }
    assert!(sent(&mut s, now).is_empty());
    assert_eq!(s.stats().invalid, 6);
}

#[test]
fn transfers_over_ipv6() {
    let mut net = Net::new(vec![Config::default(), Config::default()], Path::default(), 1);
    let (client, server) = net.connect_to(1, addr("[fd00::1]:80"));
    let mut t = Transfer::new((1, client), (0, server), 1 << 20);
    net.run(10 * SECOND, |net| t.poll(net));
    assert_eq!(net.hosts[1].tcp(net.now, client).unwrap().info().mss, 1440);
}

/// Does what a device with GSO does.
fn segment(packet: &[u8], size: usize) -> Vec<Vec<u8>> {
    let p = IpPacket::parse(packet).unwrap();
    let t = TcpSegment::parse(p.payload).unwrap();
    let header = p.payload.len() - t.payload.len();
    // The sum of the pseudo-header is there already.
    let pseudo = !transport_checksum(p.src, p.dst, 6, &vec![0; p.payload.len()]);
    let field = u16::from_be_bytes([p.payload[16], p.payload[17]]);
    let zeros = |sum: u16| if sum == 0xffff { 0 } else { sum };
    assert_eq!(zeros(field), zeros(pseudo));
    let count = t.payload.len().div_ceil(size);
    let parts = t.payload.chunks(size).enumerate().map(|(i, data)| {
        let mut b = [&p.payload[..header], data].concat();
        b[4..8].copy_from_slice(&(t.seq.wrapping_add((i * size) as u32)).to_be_bytes());
        if i + 1 < count {
            b[13] &= !(F::PSH | F::FIN).0;
        }
        b[16..18].fill(0);
        let sum = transport_checksum(p.src, p.dst, 6, &b);
        b[16..18].copy_from_slice(&sum.to_be_bytes());
        ip_packet(p.src, p.dst, 6, &b)
    });
    parts.collect()
}

#[test]
fn large_packets_for_the_device() {
    for timestamps in [false, true] {
        let config = Config { gso_max_size: 65_535, timestamps, ..Config::default() };
        let mut options = [mss_option(1460), vec![4, 2, 1, 1, 1, 3, 3, 7]].concat();
        if timestamps {
            options.extend([1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0]);
        }
        let mut p = Peer::new(config);
        p.send(Seg { options, ..p.seg(F::SYN) });
        let answer = p.recv_one();
        (p.seq, p.ack) = (p.seq + 1, answer.seq + 1);
        let options = if timestamps { vec![1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0] } else { vec![] };
        p.send(Seg { options: options.clone(), ..p.seg(F::ACK) });
        let [Event::Connected(handle)] = events(&mut p.stack)[..] else { panic!() };
        let total = 200_000;
        p.write(handle, &(0..total).map(pattern).collect::<Vec<_>>());
        p.stack.tcp(p.now, handle).unwrap().shutdown_write();
        let (mut received, mut largest) = (0, 0);
        while received < total {
            let mut segs = Vec::new();
            while let Some(packet) = p.stack.poll_transmit(p.now) {
                largest = largest.max(packet.len());
                match packet.gso_size() {
                    Some(size) => segs.extend(segment(&packet, size)),
                    None => segs.push(packet.to_vec()),
                }
            }
            assert!(!segs.is_empty());
            for packet in segs {
                assert!(packet.len() <= 1500);
                let seg = Seg::parse(&packet).unwrap();
                assert_eq!(seg.seq, p.ack);
                assert!(seg.data.iter().enumerate().all(|(i, &b)| b == pattern(received + i)));
                received += seg.data.len();
                p.ack += seg.sequence_len();
            }
            p.now += MS;
            p.send(Seg { options: options.clone(), ..p.seg(F::ACK) });
        }
        assert!(largest > 40_000, "{largest}");
    }
}

impl Seg {
    fn sequence_len(&self) -> u32 {
        self.data.len() as u32 + u32::from(self.has(F::FIN)) + u32::from(self.has(F::SYN))
    }
}

#[test]
fn headroom_and_checksums() {
    let config = Config { headroom: 14, transport_checksums: false, ..Config::default() };
    let (mut s, now) = stack(config);
    s.send_udp(now, addr("192.0.2.1:1"), addr("192.0.2.2:2"), b"x").unwrap();
    let mut packet = s.poll_transmit(now).unwrap();
    assert_eq!((packet.len(), packet.with_headroom().len()), (29, 43));
    assert_eq!(packet[26..28], [0, 0]);
    packet.with_headroom()[..14].fill(9);
    let bytes = packet.into_vec();
    assert_eq!((bytes.len(), bytes[13], bytes[14]), (43, 9, 0x45));
    // The peer's are not looked at either.
    let mut packet = udp_packet(addr("192.0.2.2:1"), addr("192.0.2.1:2"), b"xyz");
    packet[26] ^= 1;
    s.receive(now, &packet).unwrap();
}
