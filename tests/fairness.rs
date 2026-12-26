//! Several connections that share a link or a device.

mod common;

use common::*;
use lightstack::congestion::CongestionControl;
use lightstack::{Config, LossRecovery, Scheduler};

fn config(congestion_control: CongestionControl) -> Config {
    Config { congestion_control, loss_recovery: LossRecovery::RackTlp, ..Config::remote_tunnel() }
}

/// How evenly something is shared: 1 if everybody gets the same.
fn jain(shares: &[f64]) -> f64 {
    let sum: f64 = shares.iter().sum();
    sum * sum / (shares.len() as f64 * shares.iter().map(|x| x * x).sum::<f64>())
}

/// Lets one host for each algorithm send through the same link, and returns how many
/// bytes each has moved in three periods of 10 seconds, after some time to settle.
fn share(kinds: &[CongestionControl], path: Path, rates: [u64; 3]) -> Vec<[f64; 3]> {
    let mut configs = vec![config(CongestionControl::Cubic)];
    configs.extend(kinds.iter().map(|kind| config(kind.clone())));
    let mut net = Net::new(configs, Path { rate: Some(rates[0]), ..path }, 11);
    net.set_path(false, Path { rate: None, loss: 0.0, ..path });
    let mut transfers: Vec<_> = (1..=kinds.len())
        .map(|host| {
            let (client, server) = net.connect(host, 80);
            Transfer::new((host, client), (0, server), usize::MAX)
        })
        .collect();
    let mut run = |net: &mut Net, time| {
        let end = net.now + time;
        while net.step(end) {
            for t in &mut transfers {
                t.poll(net);
            }
        }
        transfers.iter().map(|t| t.received as f64).collect::<Vec<_>>()
    };
    let mut before = run(&mut net, 4 * SECOND + 8 * path.delay);
    let mut result = vec![[0.0; 3]; kinds.len()];
    for (period, rate) in rates.into_iter().enumerate() {
        net.set_path(true, Path { rate: Some(rate), ..path });
        let after = run(&mut net, 10 * SECOND);
        for i in 0..kinds.len() {
            result[i][period] = after[i] - before[i];
            assert!(result[i][period] > 0.0, "{:?} has got nothing", kinds[i]);
        }
        before = after;
    }
    result
}

fn check(kinds: &[CongestionControl], path: Path, rates: [u64; 3], least: f64) {
    let shares = share(kinds, path, rates);
    let totals: Vec<f64> = shares.iter().map(|s| s.iter().sum()).collect();
    let capacity: f64 = rates.iter().map(|&rate| rate as f64 * 10.0).sum();
    let used = totals.iter().sum::<f64>() / capacity;
    println!("{:.2}% loss: {used:.2} used, jain {:.2}, {shares:.0?}", path.loss * 100.0, jain(&totals));
    assert!(used > 0.6, "only {used:.2} of the link was used");
    assert!(jain(&totals) > least, "{totals:?}");
}

const RATE: u64 = 1_250_000;

fn path(rtt: u32, loss: f64, packets: usize) -> Path {
    Path { delay: rtt * MS / 2, loss, queue: packets * 1500, ..Path::default() }
}

#[test]
fn bbr_shares_with_itself() {
    let kinds = [CongestionControl::Bbr, CongestionControl::Bbr];
    check(&kinds, path(50, 0.0, 32), [RATE; 3], 0.8);
    check(&kinds, path(200, 0.001, 64), [RATE; 3], 0.8);
}

#[test]
fn bbr_shares_with_cubic() {
    let kinds = [CongestionControl::Bbr, CongestionControl::Bbr, CongestionControl::Cubic];
    check(&kinds, path(50, 0.0, 32), [RATE; 3], 0.6);
}

#[test]
fn bbr_does_not_mind_some_loss() {
    let kinds = [CongestionControl::Bbr, CongestionControl::Bbr];
    check(&kinds, path(100, 0.01, 64), [RATE; 3], 0.8);
}

#[test]
fn bbr_follows_the_bandwidth() {
    let kinds = [CongestionControl::Bbr, CongestionControl::Bbr];
    check(&kinds, path(100, 0.0, 32), [RATE, RATE / 2, RATE], 0.8);
}

#[test]
fn loss_based_ones_share() {
    for kind in [CongestionControl::Cubic, CongestionControl::Reno] {
        check(&[kind.clone(), kind], path(50, 0.0, 32), [RATE; 3], 0.8);
    }
}

/// Sends datagrams from many ports to two hosts, faster than the device takes them.
fn through_the_device(scheduler: Scheduler) -> [f64; 2] {
    let now = std::time::Instant::now();
    let config = Config { any_ip: true, scheduler, queue_packets: 200, ..Config::default() };
    let mut stack = lightstack::Stack::new(config, now).unwrap();
    let mut bytes = [0.0; 2];
    for round in 0..20_000 {
        let now = now + round * MS / 10;
        // One host has nine flows, and the other one has only one, which comes last.
        for flow in 0..10 {
            let host = usize::from(flow == 9);
            let (src, dst) = (addr(&format!("192.0.2.1:{}", 1000 + flow)), format!("10.0.0.{}:7", host + 1));
            let _ = stack.send_udp(now, src, addr(&dst), &[0; 1000]);
        }
        if let Some(packet) = stack.poll_transmit(now) {
            bytes[usize::from(packet[19] == 2)] += packet.len() as f64;
        }
    }
    bytes
}

#[test]
fn the_device_is_shared_by_hosts() {
    let fair = through_the_device(Scheduler::Fair);
    assert!(jain(&fair) > 0.99, "{fair:?}");
    let fifo = through_the_device(Scheduler::Fifo);
    assert!(jain(&fifo) < 0.9, "{fifo:?}");
}

/// Sends to two hosts with TCP, over nine connections to the first one and one to the
/// second one, as fast as the device takes it.
fn connections_through_the_device(scheduler: Scheduler, gso_max_size: usize) -> [f64; 2] {
    let mut now = std::time::Instant::now();
    let stack = |address: &str, config| {
        let config = Config { addresses: vec![ip(address)], seed: Some(1), ..config };
        lightstack::Stack::new(config, now).unwrap()
    };
    let mut server = stack("192.0.2.1", Config { scheduler, gso_max_size, ..Config::default() });
    server.listen(80, lightstack::Accept::Immediate).unwrap();
    let mut clients = ["10.0.0.1", "10.0.0.2"].map(|a| stack(a, Config::default()));
    for i in 0..10 {
        clients[i / 9].connect(now, None, addr("192.0.2.1:80")).unwrap();
    }
    let (mut bytes, mut buf) = ([0.0; 2], vec![0; 1 << 16]);
    for round in 0..20_000 {
        now += MS / 10;
        for client in &mut clients {
            client.poll_timers(now);
            while let Some(packet) = client.poll_transmit(now) {
                server.receive(now, &packet).unwrap();
            }
        }
        server.poll_timers(now);
        while server.poll_event().is_some() {}
        for handle in server.tcp_handles().collect::<Vec<_>>() {
            while server.tcp(now, handle).unwrap().send(&buf).is_ok() {}
        }
        let Some(packet) = server.poll_transmit(now) else { continue };
        let host = usize::from(packet[19] == 2);
        if round >= 2000 {
            bytes[host] += packet.len() as f64;
        }
        clients[host].receive_verified(now, &packet).unwrap();
        for handle in clients[host].tcp_handles().collect::<Vec<_>>() {
            while let Ok(1..) = clients[host].tcp(now, handle).unwrap().recv(&mut buf) {}
        }
    }
    assert_eq!(server.stats().retransmissions, 0);
    bytes
}

#[test]
fn connections_share_the_device_by_hosts() {
    for gso_max_size in [0, 30_000] {
        let fair = connections_through_the_device(Scheduler::Fair, gso_max_size);
        assert!(jain(&fair) > 0.99, "{fair:?}");
        // Without that, all connections get the same.
        let fifo = connections_through_the_device(Scheduler::Fifo, gso_max_size);
        assert!((7.0..11.0).contains(&(fifo[0] / fifo[1])), "{fifo:?}");
    }
}
