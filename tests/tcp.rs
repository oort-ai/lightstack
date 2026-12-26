//! Connections, one packet at a time.

mod common;

use common::*;
use lightstack::wire::TcpFlags as F;
use lightstack::{Accept, Config, Endpoint, Error, Event, Reject, Stack, TcpHandle, TcpState};

fn config() -> Config {
    Config { delayed_ack: std::time::Duration::ZERO, ..Config::default() }
}

fn state(p: &mut Peer, handle: TcpHandle) -> TcpState {
    p.stack.tcp(p.now, handle).unwrap().state()
}

// Handshakes.

#[test]
fn passive_handshake_negotiates_options() {
    let mut p = Peer::new(Config { timestamps: true, ..config() });
    let options = [mss_option(1000), vec![4, 2, 8, 10, 0, 0, 0, 9, 0, 0, 0, 0, 1, 3, 3, 5]].concat();
    p.send(Seg { options, ..p.seg(F::SYN) });
    let answer = p.recv_one();
    assert_eq!((answer.flags, answer.ack), (F::SYN | F::ACK, PEER_ISN + 1));
    let o = answer.parsed_options();
    assert_eq!((o.mss, o.window_scale, o.sack_permitted), (Some(1460), Some(8), true));
    assert_eq!(o.timestamps.unwrap().1, 9);

    // Without any options, there are none in the answer but the MSS.
    let mut p = Peer::new(Config { timestamps: true, ..config() });
    p.send(p.seg(F::SYN));
    let o = p.recv_one().parsed_options();
    assert_eq!((o.mss, o.window_scale, o.sack_permitted, o.timestamps), (Some(1460), None, false, None));
}

#[test]
fn data_goes_both_ways() {
    let (mut p, handle) = Peer::connected(config(), &mss_option(1000));
    p.send_data(0, b"hello");
    assert_eq!(events(&mut p.stack), [Event::Readable(handle)]);
    assert_eq!(p.recv_one().ack, p.seq + 5);
    p.seq += 5;
    assert_eq!(p.read(handle).unwrap(), b"hello");
    assert_eq!(p.read(handle), Err(Error::WouldBlock));

    p.write(handle, &[7; 2500]);
    let sent = p.recv();
    assert_eq!(sent.iter().map(|s| s.data.len()).collect::<Vec<_>>(), [1000, 1000, 500]);
    assert_eq!(sent[0].seq, p.ack);
    assert!(!sent[1].has(F::PSH) && sent[2].has(F::PSH));
    p.send_ack(p.ack + 2500, vec![]);
    assert_eq!(p.stack.tcp(p.now, handle).unwrap().info().send_queue, 0);
    assert!(p.wait(10 * SECOND).is_empty());
}

#[test]
fn deferred_connections_get_no_answer_until_they_are_confirmed() {
    let mut p = Peer::new(Config { any_ip: true, mtu: 15_000, ..config() });
    p.stack.unlisten(80);
    p.stack.listen(Endpoint::Any, Accept::Deferred).unwrap();
    p.local = addr("198.51.100.7:443");
    let syn = Seg { options: mss_option(14_960), ..p.seg(F::SYN) };
    p.send(syn.clone());
    let [Event::Incoming(handle)] = events(&mut p.stack)[..] else { panic!() };
    let tcp = p.stack.tcp(p.now, handle).unwrap();
    assert_eq!((tcp.local_addr(), tcp.remote_addr()), (p.local, p.remote));
    assert_eq!(tcp.state(), TcpState::Pending);
    // The peer tries again, which changes nothing.
    assert!(p.wait(SECOND).is_empty());
    p.send(syn);
    assert!(p.recv().is_empty() && events(&mut p.stack).is_empty());

    p.stack.tcp(p.now, handle).unwrap().confirm().unwrap();
    let answer = p.recv_one();
    assert_eq!((answer.flags, answer.ack), (F::SYN | F::ACK, PEER_ISN + 1));
    assert_eq!(answer.parsed_options().mss, Some(14_960));
    assert_eq!(p.stack.tcp(p.now, handle).unwrap().confirm(), Err(Error::InvalidState));
    (p.seq, p.ack) = (p.seq + 1, answer.seq + 1);
    p.send(p.seg(F::ACK));
    assert_eq!(events(&mut p.stack), [Event::Connected(handle)]);
    p.write(handle, &[1; 14_960]);
    assert_eq!(p.recv_one().data.len(), 14_960);
}

#[test]
fn data_can_be_queued_before_the_connection_is_established() {
    let mut p = Peer::new(config());
    p.stack.unlisten(80);
    p.stack.listen(80, Accept::Deferred).unwrap();
    p.send(p.seg(F::SYN));
    let [Event::Incoming(handle)] = events(&mut p.stack)[..] else { panic!() };
    p.write(handle, b"early");
    p.stack.tcp(p.now, handle).unwrap().confirm().unwrap();
    p.stack.tcp(p.now, handle).unwrap().shutdown_write();
    let answer = p.recv_one();
    (p.seq, p.ack) = (p.seq + 1, answer.seq + 1);
    p.send(p.seg(F::ACK));
    let sent = p.recv();
    assert_eq!((&sent[0].data[..], sent[1].flags), (&b"early"[..], F::FIN | F::ACK));
    assert_eq!(state(&mut p, handle), TcpState::FinWait1);
}

#[test]
fn deferred_connections_can_be_rejected() {
    for how in [Reject::Reset, Reject::Unreachable, Reject::Drop] {
        let mut p = Peer::new(config());
        p.stack.unlisten(80);
        p.stack.listen(80, Accept::Deferred).unwrap();
        p.send(p.seg(F::SYN));
        let [Event::Incoming(handle)] = events(&mut p.stack)[..] else { panic!() };
        p.stack.tcp(p.now, handle).unwrap().reject(how).unwrap();
        assert!(p.stack.tcp(p.now, handle).is_err());
        let sent = p.packets();
        match how {
            Reject::Reset => {
                let rst = Seg::parse(&sent[0]).unwrap();
                assert_eq!((rst.seq, rst.ack, rst.flags), (0, PEER_ISN + 1, F::RST | F::ACK));
            }
            Reject::Unreachable => {
                let icmp = lightstack::wire::IpPacket::parse(&sent[0]).unwrap();
                assert_eq!((icmp.protocol, &icmp.payload[..2]), (1, &[3, 1][..]));
                assert_eq!(icmp.payload[8 + 20..][..8], p.seg(F::SYN).build()[20..28]);
            }
            Reject::Drop => assert!(sent.is_empty()),
        }
        assert_eq!((p.stack.stats().connections, p.stack.stats().memory), (0, p.stack.stats().memory_cached));
        // The peer can try again.
        p.send(p.seg(F::SYN));
        assert!(matches!(events(&mut p.stack)[..], [Event::Incoming(_)]));
    }
}

#[test]
fn deferred_connections_end_without_a_decision() {
    let mut p = Peer::new(Config { accept_timeout: 5 * SECOND, ..config() });
    p.stack.unlisten(80);
    p.stack.listen(80, Accept::Deferred).unwrap();
    p.send(p.seg(F::SYN));
    let [Event::Incoming(first)] = events(&mut p.stack)[..] else { panic!() };
    // A new attempt with another sequence number replaces it.
    p.seq += 77;
    p.send(p.seg(F::SYN));
    let [Event::Closed(closed), Event::Incoming(second)] = events(&mut p.stack)[..] else { panic!() };
    assert_eq!((closed, state(&mut p, first)), (first, TcpState::Closed));
    assert_eq!(p.stack.tcp(p.now, first).unwrap().confirm(), Err(Error::Reset));
    p.stack.tcp(p.now, first).unwrap().close();
    let sent = p.wait(10 * SECOND);
    assert_eq!((sent.len(), sent[0].flags), (1, F::RST | F::ACK));
    assert_eq!(events(&mut p.stack), [Event::Closed(second)]);
    assert_eq!(p.stack.tcp(p.now, second).unwrap().error(), Some(Error::TimedOut));

    // The peer gives up.
    p.seq += 77;
    p.send(p.seg(F::SYN));
    let [Event::Incoming(third)] = events(&mut p.stack)[..] else { panic!() };
    p.send(Seg { seq: p.seq + 1, ..p.seg(F::RST) });
    assert_eq!(events(&mut p.stack), [Event::Closed(third)]);
}

#[test]
fn lost_syn_ack_is_sent_again() {
    let mut p = Peer::new(config());
    p.send(p.seg(F::SYN));
    let first = p.recv_one();
    assert_eq!(p.wait(SECOND), std::slice::from_ref(&first));
    p.send(p.seg(F::SYN));
    assert_eq!(p.recv(), [first]);
    assert!(p.wait(60 * SECOND).len() < 6);
    assert_eq!(p.stack.stats().pending_connections, 0);
}

#[test]
fn active_open() {
    let mut p = Peer::new(config());
    let handle = p.stack.connect(p.now, None, p.remote).unwrap();
    let syn = p.recv_one();
    assert_eq!((syn.flags, syn.dst, syn.src.ip()), (F::SYN, p.remote, p.local.ip()));
    assert_eq!(p.wait(SECOND), std::slice::from_ref(&syn), "it is sent again");
    p.local = syn.src;
    // Not an answer to this.
    p.ack = syn.seq;
    p.send(p.seg(F::SYN | F::ACK));
    assert_eq!((p.recv_one().flags, state(&mut p, handle)), (F::RST, TcpState::SynSent));
    p.ack = syn.seq + 1;
    p.send(Seg { data: b"hi".to_vec(), ..p.seg(F::SYN | F::ACK) });
    assert_eq!(events(&mut p.stack), [Event::Connected(handle), Event::Readable(handle)]);
    assert_eq!(p.read(handle).unwrap(), b"hi");
    assert_eq!(p.recv().last().unwrap().ack, p.seq + 3);

    let refused = p.stack.connect(p.now, None, p.remote).unwrap();
    let syn = p.recv_one();
    p.local = syn.src;
    p.ack = syn.seq + 1;
    p.send(p.seg(F::RST | F::ACK));
    assert_eq!(events(&mut p.stack), [Event::Closed(refused)]);
    assert_eq!(p.read(refused), Err(Error::Refused));
}

#[test]
fn simultaneous_open_and_close() {
    let mut p = Peer::new(config());
    let handle = p.stack.connect(p.now, Some(p.local), p.remote).unwrap();
    let syn = p.recv_one();
    p.send(p.seg(F::SYN));
    let answer = p.recv_one();
    assert_eq!((answer.flags, answer.seq, answer.ack), (F::SYN | F::ACK, syn.seq, p.seq + 1));
    (p.seq, p.ack) = (p.seq + 1, syn.seq + 1);
    p.send(p.seg(F::ACK));
    assert_eq!(events(&mut p.stack), [Event::Connected(handle)]);

    p.stack.tcp(p.now, handle).unwrap().shutdown_write();
    assert!(p.recv_one().has(F::FIN));
    p.send(p.seg(F::FIN | F::ACK));
    assert_eq!(state(&mut p, handle), TcpState::Closing);
    p.send(Seg { seq: p.seq + 1, ack: p.ack + 1, ..p.seg(F::ACK) });
    assert_eq!(state(&mut p, handle), TcpState::TimeWait);
    assert_eq!(p.read(handle).unwrap(), b"");
}

// The data.

#[test]
fn reordered_and_overlapping_data() {
    for start in [PEER_ISN, 0xffff_fff0] {
        let mut p = Peer::new(config());
        p.seq = start;
        let handle = p.handshake(&[4, 2]);
        p.send_data(20, &[3; 10]);
        let base = p.seq;
        let at = |n: u32| base.wrapping_add(n);
        assert_eq!(p.recv_one().sack(), [(at(20), at(30))]);
        p.send_data(40, &[5; 10]);
        assert_eq!(p.recv_one().sack(), [(at(40), at(50)), (at(20), at(30))]);
        // It touches one block and overlaps the other one, which comes first now.
        p.send_data(28, &[4; 12]);
        let ack = p.recv_one();
        assert_eq!((ack.ack, &ack.sack()[..]), (base, &[(at(28), at(30)), (at(20), at(50))][..]));
        assert_eq!(p.read(handle), Err(Error::WouldBlock));
        p.send_data(0, &[1; 25]);
        let ack = p.recv_one();
        assert_eq!((ack.ack, &ack.sack()[..]), (at(50), &[(at(20), at(25))][..]));
        let data = p.read(handle).unwrap();
        assert_eq!((data.len(), &data[..20], data[49]), (50, &[1; 20][..], 5));

        // Old data, then a FIN that comes too early, with data behind it.
        p.send_data(10, &[9; 10]);
        assert_eq!(p.recv_one().sack(), [(at(10), at(20))]);
        p.send(Seg { seq: at(60), data: vec![8; 5], ..p.seg(F::FIN | F::ACK) });
        p.send_data(60, &[8; 20]);
        assert_eq!(p.read(handle), Err(Error::WouldBlock));
        p.send_data(50, &[7; 10]);
        assert_eq!(p.recv().last().unwrap().ack, at(66));
        let data = p.read(handle).unwrap();
        assert_eq!((data.len(), data[9], data[14]), (15, 7, 8));
        assert_eq!(p.read(handle).unwrap(), b"");
        assert_eq!(state(&mut p, handle), TcpState::CloseWait);
    }
}

#[test]
fn sequence_numbers_of_this_side_wrap() {
    // Whatever the seed, some first sequence number is close to the end.
    let mut wrapped = 0;
    for seed in 0..40_000 {
        let mut p = Peer::new(Config { seed: Some(seed), ..config() });
        p.send(Seg { options: mss_option(1000), ..p.seg(F::SYN) });
        let answer = p.recv_one();
        if answer.seq < u32::MAX - 100_000 {
            continue;
        }
        wrapped += 1;
        (p.seq, p.ack) = (p.seq + 1, answer.seq.wrapping_add(1));
        p.send(p.seg(F::ACK));
        let [Event::Connected(handle)] = events(&mut p.stack)[..] else { panic!() };
        p.write(handle, &(0..200_000).map(pattern).collect::<Vec<_>>());
        let mut received = 0;
        while received < 200_000 {
            for seg in p.recv() {
                assert_eq!(seg.seq, p.ack);
                assert!(seg.data.iter().enumerate().all(|(i, &b)| b == pattern(received + i)));
                p.ack = p.ack.wrapping_add(seg.data.len() as u32);
                received += seg.data.len();
            }
            p.send_ack(p.ack, vec![]);
        }
        break;
    }
    assert_eq!(wrapped, 1, "no seed was good");
}

#[test]
fn acknowledgements_can_wait_for_more_data() {
    let (mut p, handle) = Peer::connected(Config::default(), &[]);
    p.send_data(0, b"a");
    assert!(p.recv().is_empty());
    assert!(p.wait(19 * MS).is_empty());
    assert_eq!(p.wait(MS).len(), 1);
    // The second one does not wait, and an answer takes it along.
    p.send_data(1, b"b");
    p.send_data(2, b"c");
    assert_eq!(p.recv_one().ack, p.seq + 3);
    p.send_data(3, b"d");
    p.write(handle, b"answer");
    assert_eq!(p.recv_one().ack, p.seq + 4);
    assert!(p.wait(100 * MS).is_empty());
}

#[test]
fn windows_open_and_close() {
    let limit = 4096;
    let (mut p, handle) =
        Peer::connected(Config { receive_buffer: limit, max_receive_buffer: limit, ..config() }, &[]);
    p.send_data(0, &vec![1; limit]);
    assert_eq!(p.recv_one().window, 0);
    // An acknowledgement from the right edge of the window counts.
    p.write(handle, b"x");
    assert_eq!(p.recv_one().data, b"x");
    p.send(Seg { seq: p.seq + limit as u32, ack: p.ack + 1, ..p.seg(F::ACK) });
    assert_eq!(p.stack.tcp(p.now, handle).unwrap().info().send_queue, 0);
    // More does not.
    p.send_data(limit as u32, b"z");
    assert_eq!(p.recv_one().ack, p.seq + limit as u32);

    // Reading byte by byte must not cause an update for each.
    let mut updates = Vec::new();
    for _ in 0..limit {
        let mut b = [0];
        assert_eq!(p.stack.tcp(p.now, handle).unwrap().recv(&mut b), Ok(1));
        updates.extend(p.recv());
    }
    assert!((1..=4).contains(&updates.len()), "{}", updates.len());
    assert!(updates.last().unwrap().window as usize >= limit / 2);
}

#[test]
fn offered_windows_stay_open() {
    let (mut p, handle) = Peer::connected(Config::default(), &[1, 3, 3, 0]);
    // The window is rounded down in the header, but its right edge does not move.
    p.send_data(0, &[1; 1000]);
    p.send_data(1000, &[1; 1]);
    p.recv();
    p.send_data(65_536 - 200, &[2; 200]);
    assert_eq!(p.recv().last().unwrap().ack, p.seq + 1001);
    p.send_data(1001, &vec![1; 65_536 - 1201]);
    assert_eq!(p.read(handle).unwrap().len(), 65_536);
}

#[test]
fn receive_buffers_grow_for_fast_connections() {
    let path = Path { delay: 50 * MS, ..Path::default() };
    let config = Config { send_buffer: 8 << 20, ..Config::default() };
    let mut net = Net::new(vec![config.clone(), config], path, 1);
    let (client, server) = net.connect(1, 80);
    let mut t = Transfer::new((1, client), (0, server), 20 << 20);
    let mut largest = 0;
    net.run(60 * SECOND, |net| {
        let done = t.poll(net);
        largest = largest.max(net.hosts[0].tcp(net.now, server).unwrap().info().receive_limit);
        done
    });
    assert!(largest >= 1 << 20, "{largest}");
}

#[test]
fn zero_windows_are_probed() {
    let mut p = Peer::new(config());
    p.window = 0;
    let handle = p.handshake(&[]);
    p.write(handle, &[1; 100]);
    assert!(p.recv().is_empty());
    let probes = p.wait(10 * SECOND);
    assert!((2..5).contains(&probes.len()));
    assert!(probes.iter().all(|s| s.seq == p.ack - 1 && s.data.is_empty()));
    // As long as the peer answers, this goes on.
    for _ in 0..100 {
        p.wait(20 * SECOND);
        p.send(p.seg(F::ACK));
    }
    p.window = 40;
    p.send(p.seg(F::ACK));
    assert_eq!(p.recv_one().data.len(), 40);
    p.window = 0;
    p.send_ack(p.ack + 40, vec![]);
    p.wait(1000 * SECOND);
    assert_eq!(events(&mut p.stack), [Event::Closed(handle)]);
    assert_eq!(p.stack.tcp(p.now, handle).unwrap().error(), Some(Error::TimedOut));
}

#[test]
fn writers_learn_when_there_is_room() {
    let (mut p, handle) = Peer::connected(Config { send_buffer: 8192, ..config() }, &mss_option(1000));
    let mut tcp = p.stack.tcp(p.now, handle).unwrap();
    assert_eq!(tcp.send(&[1; 10_000]), Ok(8192));
    assert_eq!((tcp.send(&[1]), tcp.send_capacity()), (Err(Error::WouldBlock), 0));
    assert!(events(&mut p.stack).is_empty());
    p.recv();
    p.send_ack(p.ack + 1000, vec![]);
    assert!(events(&mut p.stack).is_empty(), "that is too little");
    p.send_ack(p.ack + 3000, vec![]);
    assert_eq!(events(&mut p.stack), [Event::Writable(handle)]);
    p.send_ack(p.ack + 8192, vec![]);
    assert!(events(&mut p.stack).is_empty(), "nobody has asked again");
}

#[test]
fn closures_read_and_write_in_place() {
    let (mut p, handle) = Peer::connected(config(), &[]);
    let mut tcp = p.stack.tcp(p.now, handle).unwrap();
    let written = tcp.send_with(100, |room| {
        room[..5].copy_from_slice(b"hello");
        (5, room.len())
    });
    assert_eq!(written, Ok(100));
    assert_eq!(p.recv_one().data, b"hello");
    p.send_data(0, b"world");
    let mut tcp = p.stack.tcp(p.now, handle).unwrap();
    assert_eq!(tcp.peek(), (&b"world"[..], &b""[..]));
    assert_eq!(tcp.recv_with(|data| (2, data.len())), Ok(5));
    assert_eq!(tcp.recv_with(|data| (data.len(), data.to_vec())), Ok(b"rld".to_vec()));
    assert_eq!(tcp.recv_with(|_| (0, ())), Err(Error::WouldBlock));
    p.seq += 5;
    // Nothing written needs no memory.
    let before = p.stack.stats().memory - p.stack.stats().memory_cached;
    let mut tcp = p.stack.tcp(p.now, handle).unwrap();
    p.now += MS;
    tcp.send_with(1 << 16, |_| (0, ())).unwrap();
    p.send_ack(p.ack + 5, vec![]);
    assert!(p.stack.stats().memory - p.stack.stats().memory_cached <= before);
}

#[test]
fn timestamps() {
    let options = |value: u32, echo: u32| {
        [vec![1, 1, 8, 10], value.to_be_bytes().to_vec(), echo.to_be_bytes().to_vec()].concat()
    };
    let mut p = Peer::new(Config { timestamps: true, ..config() });
    p.send(Seg { options: options(500, 0), ..p.seg(F::SYN) });
    let answer = p.recv_one();
    let (value, echo) = answer.parsed_options().timestamps.unwrap();
    assert_eq!(echo, 500);
    (p.seq, p.ack) = (p.seq + 1, answer.seq + 1);
    p.now += 70 * MS;
    p.send(Seg { options: options(510, value), ..p.seg(F::ACK) });
    let [Event::Connected(handle)] = events(&mut p.stack)[..] else { panic!() };
    p.write(handle, &[1; 536]);
    let sent = p.recv();
    assert_eq!(sent.iter().map(|s| s.data.len()).collect::<Vec<_>>(), [524, 12]);
    assert_eq!(sent[0].parsed_options().timestamps, Some((value + 70, 510)));

    // A segment from the past is not data, and one without a time neither.
    p.send(Seg { options: options(509, value), data: vec![1], ..p.seg(F::ACK) });
    assert_eq!(p.recv_one().ack, p.seq);
    p.send(Seg { data: vec![1], ..p.seg(F::ACK) });
    assert_eq!(p.read(handle), Err(Error::WouldBlock));
    p.send(Seg { options: options(511, value), data: vec![1], ..p.seg(F::ACK) });
    assert_eq!(p.read(handle).unwrap(), [1]);
    p.seq += 1;

    // They measure the round trip even if data was sent twice.
    assert!(!p.wait(2 * SECOND).is_empty());
    let last = p.stack.tcp(p.now, handle).unwrap().info();
    let echo = value + 70 + 2000 - 5;
    p.send(Seg { ack: p.ack + 536, options: options(520, echo), ..p.seg(F::ACK) });
    let info = p.stack.tcp(p.now, handle).unwrap().info();
    assert!(info.rtt < last.rtt && info.retransmission_timeout == SECOND, "{info:?}");
}

// The end.

#[test]
fn half_closed_connections_go_on() {
    let (mut p, handle) = Peer::connected(config(), &[]);
    p.stack.tcp(p.now, handle).unwrap().shutdown_write();
    assert_eq!(p.recv_one().flags, F::FIN | F::ACK);
    p.send_ack(p.ack + 1, vec![]);
    p.ack += 1;
    assert_eq!(state(&mut p, handle), TcpState::FinWait2);
    assert_eq!(p.stack.tcp(p.now, handle).unwrap().send(b"x"), Err(Error::Closed));
    // The peer can think about it for an hour.
    for _ in 0..3 {
        assert!(p.wait(3600 * SECOND).is_empty());
        p.send_data(0, b"data");
        p.seq += 4;
        assert_eq!(p.read(handle).unwrap(), b"data");
        p.recv();
    }
    p.send(p.seg(F::FIN | F::ACK));
    assert_eq!((p.read(handle).unwrap(), state(&mut p, handle)), (vec![], TcpState::TimeWait));
    p.recv();
    // It did not get the answer.
    p.send(p.seg(F::FIN | F::ACK));
    assert_eq!(p.recv_one().ack, p.seq + 1);
    assert!(p.wait(119 * SECOND).is_empty());
    assert_eq!(state(&mut p, handle), TcpState::TimeWait);
    p.wait(2 * SECOND);
    assert_eq!(events(&mut p.stack).last(), Some(&Event::Closed(handle)));
    assert_eq!(p.stack.tcp(p.now, handle).unwrap().error(), None);
    p.stack.tcp(p.now, handle).unwrap().close();
    assert_eq!(p.stack.stats().connections, 0);
}

#[test]
fn close_sends_what_was_queued() {
    let (mut p, handle) = Peer::connected(config(), &mss_option(1000));
    p.write(handle, &[1; 100_000]);
    p.stack.tcp(p.now, handle).unwrap().close();
    assert_eq!(p.stack.tcp(p.now, handle).err(), Some(Error::InvalidHandle));
    let mut received = 0;
    // Slowly, so that all of it takes longer than the timeout.
    for _ in 0..1000 {
        for seg in p.wait(10 * SECOND) {
            if seg.seq == p.ack && !seg.has(F::RST) {
                received += seg.data.len();
                p.ack += seg.data.len() as u32 + u32::from(seg.has(F::FIN));
                p.send_ack(p.ack, vec![]);
            }
        }
        if received == 100_000 {
            break;
        }
    }
    assert_eq!(received, 100_000);
    p.send(p.seg(F::FIN | F::ACK));
    p.recv();
    assert_eq!(p.stack.stats().connections, 1);
    p.wait(121 * SECOND);
    assert_eq!(p.stack.stats().connections, 0);
    assert_eq!(p.stack.stats().memory, p.stack.stats().memory_cached);
    assert!(events(&mut p.stack).is_empty(), "nobody is interested any more");
}

#[test]
fn closed_connections_do_not_wait_forever() {
    // The peer has the FIN, but never sends its own.
    let (mut p, handle) = Peer::connected(config(), &[]);
    p.stack.tcp(p.now, handle).unwrap().close();
    p.recv();
    p.send_ack(p.ack + 1, vec![]);
    assert!(p.wait(119 * SECOND).is_empty());
    assert!(p.wait(2 * SECOND)[0].has(F::RST));
    assert_eq!(p.stack.stats().connections, 0);

    // It does not read, but answers.
    let (mut p, handle) = Peer::connected(config(), &[]);
    p.window = 0;
    p.send(p.seg(F::ACK));
    p.write(handle, b"data");
    p.stack.tcp(p.now, handle).unwrap().close();
    for _ in 0..130 {
        if !p.wait(SECOND).is_empty() && p.stack.stats().connections > 0 {
            p.send(p.seg(F::ACK));
        }
    }
    assert_eq!(p.stack.stats().connections, 0);
}

#[test]
fn unread_data_is_not_lost_silently() {
    // Before the close.
    let (mut p, handle) = Peer::connected(config(), &[]);
    p.send_data(0, b"data");
    p.recv();
    p.stack.tcp(p.now, handle).unwrap().close();
    assert!(p.recv_one().has(F::RST));
    assert_eq!(p.stack.stats().connections, 0);
    // And after it.
    let (mut p, handle) = Peer::connected(config(), &[]);
    p.stack.tcp(p.now, handle).unwrap().close();
    p.recv();
    p.send_data(0, b"data");
    assert!(p.recv_one().has(F::RST));
    assert_eq!(p.stack.stats().connections, 0);
    // Nobody wants it.
    let (mut p, handle) = Peer::connected(config(), &[]);
    p.send_data(0, b"data");
    p.stack.tcp(p.now, handle).unwrap().shutdown_read();
    p.send_data(4, &[1; 1000]);
    assert_eq!(p.recv().last().unwrap().ack, p.seq + 1004);
    assert_eq!(p.read(handle).unwrap(), b"");
    p.write(handle, b"still there");
    assert_eq!(p.recv_one().data, b"still there");
}

#[test]
fn resets() {
    let (mut p, handle) = Peer::connected(config(), &[]);
    // RFC 5961: only the exact number counts.
    p.send(Seg { seq: p.seq + 1, ..p.seg(F::RST) });
    assert_eq!((p.recv_one().flags, state(&mut p, handle)), (F::ACK, TcpState::Established));
    p.send(Seg { seq: p.seq - 1, ..p.seg(F::RST) });
    p.send(Seg { seq: p.seq + 70_000, ..p.seg(F::RST) });
    assert!(p.recv().is_empty());
    // A SYN does not reset it either.
    p.now += SECOND;
    p.send(p.seg(F::SYN));
    assert_eq!(p.recv_one().flags, F::ACK);

    p.send_data(0, b"last words");
    p.send(Seg { seq: p.seq + 10, ..p.seg(F::RST) });
    let all = events(&mut p.stack);
    assert_eq!(all, [Event::Readable(handle), Event::Closed(handle)]);
    assert_eq!(p.read(handle).unwrap(), b"last words");
    assert_eq!(p.read(handle), Err(Error::Reset));
    assert_eq!(p.stack.tcp(p.now, handle).unwrap().send(b"x"), Err(Error::Reset));
    p.stack.tcp(p.now, handle).unwrap().close();
    assert!(p.stack.tcp(p.now, handle).is_err());
    p.recv();

    let handle = p.handshake(&[]);
    p.stack.tcp(p.now, handle).unwrap().abort();
    let rst = p.recv().pop().unwrap();
    assert_eq!((rst.flags, rst.seq), (F::RST | F::ACK, p.ack));
}

#[test]
fn stray_segments_are_reset() {
    let mut p = Peer::new(config());
    p.ack = 5555;
    p.send(p.seg(F::ACK));
    let rst = p.recv_one();
    assert_eq!((rst.flags, rst.seq), (F::RST, 5555));
    p.local.set_port(81);
    p.send(Seg { data: vec![0; 3], ..p.seg(F::SYN) });
    let rst = p.recv_one();
    assert_eq!((rst.flags, rst.seq, rst.ack), (F::RST | F::ACK, 0, p.seq + 4));
    p.send(p.seg(F::RST));
    assert!(p.recv().is_empty());
}

#[test]
fn time_wait_yields_to_new_connections() {
    let (mut p, handle) = Peer::connected(config(), &[]);
    p.stack.tcp(p.now, handle).unwrap().close();
    p.recv();
    p.send(Seg { ack: p.ack + 1, ..p.seg(F::FIN | F::ACK) });
    p.recv();
    assert_eq!(p.stack.stats().connections, 1);
    // An old SYN does not count.
    p.send(Seg { seq: p.seq - 100, ..p.seg(F::SYN) });
    assert_eq!(p.recv_one().flags, F::ACK);
    p.seq += 1000;
    let handle = p.handshake(&[]);
    assert_eq!((state(&mut p, handle), p.stack.stats().connections), (TcpState::Established, 1));
}

#[test]
fn time_wait_yields_its_place() {
    let mut p = Peer::new(Config { max_connections: 2, ..config() });
    for port in 0..10 {
        p.remote.set_port(5000 + port);
        let handle = p.handshake(&[]);
        p.stack.tcp(p.now, handle).unwrap().close();
        p.recv();
        p.send(Seg { ack: p.ack + 1, ..p.seg(F::FIN | F::ACK) });
        p.recv();
    }
    assert_eq!(p.stack.stats().connections, 2);
    // Those that are in use do not.
    for port in 0..2 {
        p.remote.set_port(6000 + port);
        p.handshake(&[]);
    }
    p.remote.set_port(6002);
    assert_eq!(p.stack.receive(p.now, &p.seg(F::SYN).build()), Err(Error::Limit));
    assert!(p.recv().is_empty());
}

#[test]
fn keepalives() {
    let config = Config {
        keepalive_idle: Some(10 * SECOND),
        keepalive_interval: SECOND,
        keepalive_probes: 3,
        ..config()
    };
    let (mut p, handle) = Peer::connected(config, &[]);
    for _ in 0..3 {
        assert!(p.wait(10 * SECOND - MS).is_empty());
        let probe = p.wait(MS);
        assert_eq!((probe.len(), probe[0].seq), (1, p.ack - 1));
        p.send(p.seg(F::ACK));
    }
    let probes = p.wait(20 * SECOND);
    assert_eq!((probes.len(), probes[3].flags), (4, F::RST | F::ACK));
    assert_eq!(events(&mut p.stack), [Event::Closed(handle)]);
}

#[test]
fn listeners() {
    let now = std::time::Instant::now();
    let mut s = Stack::new(Config { any_ip: true, ..config() }, now).unwrap();
    s.listen(80, Accept::Immediate).unwrap();
    s.listen(Endpoint::Any, Accept::Deferred).unwrap();
    assert_eq!(s.listen(80, Accept::Deferred), Err(Error::AddressInUse));
    assert_eq!(s.listen(0, Accept::Deferred), Err(Error::Malformed));
    s.listen(addr("[::]:80"), Accept::Deferred).unwrap();
    s.listen(addr("192.0.2.1:80"), Accept::Deferred).unwrap();
    let mut deferred = |local: &str, remote: &str| {
        let (dst, src) = (addr(local), addr(remote));
        let syn = Seg { src, dst, seq: 1, ack: 0, flags: F::SYN, window: 100, options: vec![], data: vec![] };
        s.receive(now, &syn.build()).unwrap();
        !events(&mut s).is_empty()
    };
    assert!(!deferred("192.0.2.2:80", "192.0.2.9:1"));
    assert!(deferred("192.0.2.1:80", "192.0.2.9:1"));
    assert!(deferred("192.0.2.2:81", "192.0.2.9:1"));
    assert!(deferred("[2001:db8::1]:80", "[2001:db8::2]:1"));
    assert!(s.unlisten(Endpoint::Any) && !s.unlisten(Endpoint::Any));
}
