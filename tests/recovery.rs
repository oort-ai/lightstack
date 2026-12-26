//! Lost packets, one at a time.

mod common;

use common::*;
use lightstack::congestion::CongestionControl;
use lightstack::wire::TcpFlags as F;
use lightstack::{Config, LossRecovery, TcpHandle, TcpInfo};

const SACK: &[u8] = &[2, 4, 3, 232, 4, 2, 1, 1];
const MSS: u32 = 1000;

fn config(loss_recovery: LossRecovery) -> Config {
    Config { loss_recovery, congestion_control: CongestionControl::Reno, ..Config::default() }
}

fn info(p: &mut Peer, handle: TcpHandle) -> TcpInfo {
    p.stack.tcp(p.now, handle).unwrap().info()
}

/// A connection with a round trip of 50 ms and some segments in flight, and the
/// sequence number of the first.
fn in_flight(config: Config, options: &[u8], segments: u32) -> (Peer, TcpHandle, u32) {
    let (mut p, handle) = Peer::connected(config, options);
    p.write(handle, &[0; MSS as usize]);
    // With pacing, not even the first one is sent in the same instant.
    assert_eq!(p.wait(MS).len(), 1);
    p.wait(49 * MS);
    p.ack += MSS;
    p.send(p.seg(F::ACK));
    p.write(handle, &vec![0; (segments * MSS) as usize]);
    assert_eq!(p.wait(MS).len(), segments as usize);
    let first = p.ack;
    (p, handle, first)
}

fn seqs(first: u32, segs: &[Seg]) -> Vec<u32> {
    segs.iter().map(|s| s.seq.wrapping_sub(first) / MSS).collect()
}

/// Acknowledges segments selectively, each block given by the first and the one
/// after the last.
fn sack(p: &mut Peer, first: u32, blocks: &[(u32, u32)]) -> Vec<Seg> {
    let blocks: Vec<_> = blocks.iter().map(|b| (first + b.0 * MSS, first + b.1 * MSS)).collect();
    p.send_ack(p.ack, sack_option(&blocks));
    p.recv()
}

#[test]
fn three_duplicates() {
    // With or without RACK, for a peer that cannot say what it has.
    for recovery in [LossRecovery::Classic, LossRecovery::RackTlp] {
        let (mut p, handle, first) = in_flight(config(recovery), &mss_option(1000), 6);
        p.now += 50 * MS;
        for _ in 0..2 {
            p.send(p.seg(F::ACK));
            assert!(p.recv().is_empty());
        }
        p.send(p.seg(F::ACK));
        assert_eq!(seqs(first, &p.recv()), [0]);
        // It stops at the next hole, which is sent at once.
        p.now += 50 * MS;
        p.send_ack(first + 3 * MSS, vec![]);
        assert_eq!(seqs(first, &p.recv()), [3]);
        p.send_ack(first + 6 * MSS, vec![]);
        let i = info(&mut p, handle);
        assert_eq!((i.bytes_in_flight, i.retransmissions, i.lost), (0, 2, 2 * MSS as u64));
        assert!(p.wait(10 * SECOND).is_empty());
    }
}

#[test]
fn selective_acknowledgements_show_every_hole() {
    let (mut p, handle, first) = in_flight(config(LossRecovery::Classic), SACK, 8);
    p.now += 50 * MS;
    // Something impossible is ignored.
    assert!(sack(&mut p, first, &[(1, 100)]).is_empty());
    assert_eq!(info(&mut p, handle).bytes_in_flight, 8 * MSS as u64);
    let sent = sack(&mut p, first, &[(1, 2), (3, 4), (5, 8)]);
    assert_eq!(seqs(first, &sent), [0, 2, 4]);
    assert!(sack(&mut p, first, &[(1, 2), (3, 4), (5, 8)]).is_empty(), "each only once");
    assert_eq!(info(&mut p, handle).delivered, 1 + 6 * MSS as u64);
    p.send_ack(first + 8 * MSS, vec![]);
    let i = info(&mut p, handle);
    assert_eq!((i.delivered, i.bytes_in_flight, i.lost), (1 + 9 * MSS as u64, 0, 3 * MSS as u64));
}

#[test]
fn a_late_acknowledgement_cancels_the_repair() {
    // The window has only room for some of the repairs.
    let (mut p, handle, first) = in_flight(config(LossRecovery::Classic), SACK, 10);
    p.ack += 10 * MSS;
    p.send(p.seg(F::ACK));
    let first = first + 10 * MSS;
    p.write(handle, &[0; 15 * MSS as usize]);
    assert_eq!(p.recv().len(), 15);
    p.now += 50 * MS;
    let sent = sack(&mut p, first, &[(12, 15)]);
    let sent = seqs(first, &sent);
    assert!(sent.starts_with(&[0, 1, 2]) && sent.len() < 12, "{sent:?}");
    // The others were only late.
    p.send_ack(first + 15 * MSS, vec![]);
    assert!(p.wait(SECOND).is_empty());
}

#[test]
fn timeouts() {
    let (mut p, handle, first) = in_flight(config(LossRecovery::Classic), &mss_option(1000), 3);
    assert!(p.wait(998 * MS).is_empty());
    assert_eq!(seqs(first, &p.wait(MS)), [0]);
    assert_eq!(info(&mut p, handle).congestion_window, MSS as u64);
    // The next hole does not have to wait for another one.
    p.send_ack(first + MSS, vec![]);
    assert_eq!(seqs(first, &p.recv())[0], 1);
    p.send_ack(first + 3 * MSS, vec![]);

    // Each takes twice as long as the one before, and at some time it is over.
    p.write(handle, &[0; 10]);
    let start = p.now;
    p.recv();
    let mut times = Vec::new();
    while p.stack.tcp(p.now, handle).unwrap().error().is_none() {
        if !p.wait(100 * MS).is_empty() {
            times.push((p.now - start).as_millis() / 100);
        }
    }
    assert_eq!(times[1] - times[0], 2 * times[0]);
    assert_eq!(times.len(), 13);
}

#[test]
fn a_round_trip_is_not_measured_with_a_retransmission() {
    let (mut p, handle, first) = in_flight(config(LossRecovery::Classic), &mss_option(1000), 1);
    let before = info(&mut p, handle);
    assert_eq!(p.wait(SECOND).len(), 1);
    p.send_ack(first + MSS, vec![]);
    assert_eq!(info(&mut p, handle).rtt, before.rtt);
    assert_eq!(info(&mut p, handle).retransmission_timeout, 2 * SECOND);
}

#[test]
fn selective_acknowledgements_tell_the_round_trip_time() {
    let (mut p, handle, first) = in_flight(config(LossRecovery::Classic), SACK, 2);
    assert_eq!(p.wait(998 * MS), []);
    // The first segment is sent again, which says nothing, but the timer has backed off.
    assert_eq!(p.wait(MS).len(), 1);
    assert_eq!(info(&mut p, handle).retransmission_timeout, 2 * SECOND);
    p.write(handle, &[0; MSS as usize]);
    p.send_ack(first + 2 * MSS, vec![]);
    p.ack = first + 2 * MSS;
    assert_eq!(p.recv().len(), 1);
    p.write(handle, &[0; MSS as usize]);
    p.wait(50 * MS);
    p.send_ack(p.ack, sack_option(&[(first + 3 * MSS, first + 4 * MSS)]));
    let info = info(&mut p, handle);
    assert_eq!(info.retransmission_timeout, SECOND, "{info:?}");
}

#[test]
fn selective_acknowledgements_outlive_a_timeout() {
    let (mut p, _, first) = in_flight(config(LossRecovery::Classic), SACK, 5);
    p.now += 50 * MS;
    assert!(sack(&mut p, first, &[(1, 3)]).is_empty(), "that is not enough");
    let sent = p.wait(SECOND);
    assert_eq!(seqs(first, &sent), [0]);
    p.send_ack(first + 3 * MSS, vec![]);
    assert_eq!(seqs(first, &p.recv())[0], 3);
}

#[test]
fn discarded_data_is_sent_again() {
    for recovery in [LossRecovery::Classic, LossRecovery::RackTlp] {
        let (mut p, handle, first) = in_flight(config(recovery), SACK, 6);
        p.now += 50 * MS;
        assert_eq!(seqs(first, &sack(&mut p, first, &[(1, 6)])), [0]);
        // The peer has only the first one.
        p.now += 50 * MS;
        p.send_ack(first + MSS, vec![]);
        let start = p.now;
        let sent = p.wait(100 * MS);
        assert_eq!(seqs(first, &sent)[0], 1, "{sent:?}");
        let mut acked = 1;
        while acked < 6 {
            acked += 1;
            p.send_ack(first + acked * MSS, vec![]);
            p.wait(50 * MS);
        }
        assert_eq!(info(&mut p, handle).bytes_in_flight, 0);
        assert!(p.now - start < SECOND, "it had to wait for a timeout");
    }
}

#[test]
fn reordered_acknowledgements_are_no_reneging() {
    let (mut p, handle, first) = in_flight(config(LossRecovery::RackTlp), SACK, 6);
    p.now += 50 * MS;
    sack(&mut p, first, &[(1, 6)]);
    p.now += 50 * MS;
    p.send_ack(first + MSS, vec![]);
    p.now += 5 * MS;
    p.send_ack(first + 6 * MSS, vec![]);
    assert!(p.wait(SECOND).is_empty());
    assert_eq!(info(&mut p, handle).retransmissions, 1);
}

#[test]
fn rack_waits_for_reordered_packets() {
    let (mut p, handle, first) = in_flight(config(LossRecovery::RackTlp), SACK, 3);
    p.now += 50 * MS;
    assert!(sack(&mut p, first, &[(1, 3)]).is_empty());
    let mut late = Vec::new();
    for _ in 0..13 {
        late.extend(p.wait(MS));
    }
    assert_eq!(seqs(first, &late), [0], "after a quarter of the round trip");

    let (mut p, handle2, first) = in_flight(config(LossRecovery::RackTlp), SACK, 3);
    p.now += 50 * MS;
    sack(&mut p, first, &[(1, 3)]);
    p.now += 10 * MS;
    p.send_ack(first + 3 * MSS, vec![]);
    assert!(p.wait(SECOND).is_empty());
    assert_eq!((info(&mut p, handle2).retransmissions, handle), (0, handle2));
}

#[test]
fn rack_finds_lost_retransmissions() {
    let (mut p, _, first) = in_flight(config(LossRecovery::RackTlp), SACK, 8);
    p.now += 50 * MS;
    let sent = sack(&mut p, first, &[(2, 6)]);
    assert_eq!(seqs(first, &sent), [0, 1]);
    // The second repair has arrived, but the first has not.
    p.now += 60 * MS;
    let sent = sack(&mut p, first, &[(1, 6)]);
    // The last two are older than it, too.
    assert_eq!(seqs(first, &sent), [0, 6, 7]);
}

#[test]
fn tail_losses_are_probed() {
    let (mut p, handle, first) = in_flight(config(LossRecovery::RackTlp), SACK, 3);
    let probe = p.wait(150 * MS);
    assert_eq!(seqs(first, &probe), [2], "after two round trips");
    assert_eq!(info(&mut p, handle).tail_probes, 1);
    assert_eq!(info(&mut p, handle).bytes_in_flight, 3 * MSS as u64);
    // The rest is known then, and does not need a timeout.
    let sent = sack(&mut p, first, &[(2, 3)]);
    let late = p.wait(100 * MS);
    assert_eq!(seqs(first, &[sent, late].concat()), [0, 1]);
    p.send_ack(first + 3 * MSS, vec![]);
    assert!(p.wait(SECOND).is_empty());

    // The next probe needs a new measurement of the round trip.
    p.write(handle, &[0; MSS as usize]);
    p.recv();
    p.wait(50 * MS);
    p.send_ack(first + 4 * MSS, vec![]);
    // There is only one. Then it is the turn of the timeout. This works also for a
    // connection that was closed.
    p.write(handle, &[0; MSS as usize]);
    p.stack.tcp(p.now, handle).unwrap().close();
    assert_eq!(p.recv().len(), 2);
    let sent = p.wait(500 * MS);
    assert_eq!(seqs(first, &sent), [4]);
    assert_eq!(p.wait(400 * MS).len(), 0);
    assert_eq!(p.wait(SECOND).len(), 1);
}

#[test]
fn probes_can_have_new_data() {
    let mut config = config(LossRecovery::RackTlp);
    config.congestion_control = CongestionControl::Reno;
    let (mut p, handle, first) = in_flight(config, SACK, 10);
    let window = info(&mut p, handle).congestion_window as u32 / MSS;
    p.write(handle, &[0; 20 * MSS as usize]);
    let more = p.recv();
    let next = 10 + more.len() as u32;
    assert_eq!(next, window);
    assert_eq!(seqs(first, &p.wait(150 * MS)), [next]);
}

#[test]
fn duplicates_of_everything_undo_a_recovery() {
    let mut config = config(LossRecovery::RackTlp);
    config.congestion_control = CongestionControl::Bbr;
    let (mut p, handle, first) = in_flight(config, SACK, 1);
    p.wait(50 * MS);
    p.send_ack(first + MSS, vec![]);
    p.ack = first + MSS;
    let first = p.ack;
    p.write(handle, &[0; 8 * MSS as usize]);
    assert_eq!(p.wait(20 * MS).len(), 8);
    p.now += 30 * MS;
    let mut sent = sack(&mut p, first, &[(2, 8)]);
    sent.extend(p.wait(30 * MS));
    assert_eq!(seqs(first, &sent), [0, 1]);
    // Both were only late.
    p.send_ack(first + 8 * MSS, vec![]);
    p.ack = first + 8 * MSS;
    sack(&mut p, first, &[(0, 1)]);
    assert_eq!(info(&mut p, handle).spurious_recoveries, 0);
    sack(&mut p, first, &[(1, 2)]);
    assert_eq!(info(&mut p, handle).spurious_recoveries, 1);
}

#[test]
fn small_path_mtus() {
    for (local, remote, limit) in
        [("192.0.2.1:80", "192.0.2.2:4000", 600u16), ("[2001:db8::1]:80", "[2001:db8::2]:4000", 1280)]
    {
        let header = if limit == 600 { 40 } else { 60 };
        let mut p = Peer::with_addresses(config(LossRecovery::RackTlp), local, remote);
        let handle = p.handshake(&[mss_option(1400), vec![4, 2]].concat());
        p.write(handle, &(0..4200).map(pattern).collect::<Vec<_>>());
        let sent = p.packets();
        assert_eq!(sent.len(), 3);
        let too_big = |packet: &[u8], mtu: u16| {
            let v6 = packet[0] >> 4 == 6;
            let mut b = if v6 { vec![2, 0, 0, 0, 0, 0] } else { vec![3, 4, 0, 0, 0, 0] };
            b.extend(mtu.to_be_bytes());
            b.extend(&packet[..packet.len().min(100)]);
            let (src, dst) = (addr("192.0.2.77:1").ip(), addr(local).ip());
            let src = if v6 { addr("[2001:db8::77]:1").ip() } else { src };
            let sum = if v6 {
                lightstack::wire::transport_checksum(src, dst, 58, &b)
            } else {
                lightstack::wire::checksum(&b)
            };
            b[2..4].copy_from_slice(&sum.to_be_bytes());
            ip_packet(src, dst, if v6 { 58 } else { 1 }, &b)
        };
        p.stack.receive(p.now, &too_big(&sent[0], limit)).unwrap();
        let mut sent = p.packets();
        // Everything again, in smaller packets.
        let mut data = vec![None; 4200];
        for packet in &sent {
            assert!(packet.len() <= limit as usize);
            let seg = Seg::parse(packet).unwrap();
            for (i, b) in seg.data.iter().enumerate() {
                data[(seg.seq - p.ack) as usize + i] = Some(*b);
            }
        }
        assert!(data.iter().enumerate().all(|(i, b)| *b == Some(pattern(i))));
        assert_eq!(info(&mut p, handle).mss, limit as usize - header);
        // A larger one changes nothing, and neither does one about something else.
        p.stack.receive(p.now, &too_big(&sent[0], 1400)).unwrap();
        p.send_ack(p.ack + 1000, vec![]);
        p.stack.receive(p.now, &too_big(&sent[0], 80)).unwrap();
        assert_eq!(info(&mut p, handle).mss, limit as usize - header);
        if limit == 600 {
            // An old router does not say how much it takes.
            p.stack.receive(p.now, &too_big(&sent[4], 0)).unwrap();
            assert_eq!(info(&mut p, handle).mss, 508 - 40);
            sent = p.packets();
            assert!(!sent.is_empty());
        }
        p.send_ack(p.ack + 4200, vec![]);
        assert_eq!(info(&mut p, handle).bytes_in_flight, 0);
        assert!(p.wait(SECOND).is_empty());
    }
}

#[test]
fn bbr_paces() {
    let mut config = config(LossRecovery::RackTlp);
    config.congestion_control = CongestionControl::Bbr;
    let (mut p, handle, _) = in_flight(config, SACK, 1);
    p.ack += MSS;
    p.wait(50 * MS);
    p.send(p.seg(F::ACK));
    p.write(handle, &vec![0; 30_000]);
    let at_once = p.recv().len();
    assert!((1..4).contains(&at_once), "{at_once} at once");
    let rate = info(&mut p, handle).pacing_rate.unwrap() as f64;
    let sent = p.wait(10 * MS).len();
    let expected = rate * 0.010 / MSS as f64;
    assert!((sent as f64 - expected).abs() <= 2.0, "{sent} instead of {expected}");
}
