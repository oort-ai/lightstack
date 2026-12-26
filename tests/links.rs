//! Transfers over simulated links.

mod common;

use common::*;
use lightstack::congestion::CongestionControl;
use lightstack::{Config, LossRecovery, Scheduler};

fn configs() -> Vec<(String, Config)> {
    let mut configs = Vec::new();
    for congestion_control in [CongestionControl::Reno, CongestionControl::Cubic, CongestionControl::Bbr] {
        for loss_recovery in [LossRecovery::Classic, LossRecovery::RackTlp] {
            for timestamps in [false, true] {
                let name = format!("{congestion_control:?}, {loss_recovery:?}, timestamps {timestamps}");
                let config = Config {
                    congestion_control: congestion_control.clone(),
                    loss_recovery: loss_recovery.clone(),
                    timestamps,
                    ..Config::default()
                };
                configs.push((name, config));
            }
        }
    }
    configs
}

#[test]
fn clean_link() {
    for (name, config) in configs() {
        let mut net = Net::new(vec![config.clone(), config], Path::default(), 1);
        let time = transfer(&mut net, 4 << 20, 60 * SECOND);
        println!("{name}: {time:?}");
        assert!(time < SECOND, "{name}: {time:?}");
        assert_eq!(net.hosts[1].stats().retransmissions, 0, "{name}");
    }
}

#[test]
fn bad_link() {
    let path = Path { delay: 10 * MS, jitter: 5 * MS, loss: 0.02, duplicate: 0.01, ..Path::default() };
    for (name, config) in configs() {
        for seed in 0..3 {
            let mut net = Net::new(vec![config.clone(), config.clone()], path, seed);
            let time = transfer(&mut net, 1 << 20, 120 * SECOND);
            println!("{name}: {time:?}, {} retransmissions", net.hosts[1].stats().retransmissions);
        }
    }
}

#[test]
fn terrible_link() {
    let path = Path { delay: 10 * MS, jitter: 30 * MS, loss: 0.2, duplicate: 0.1, ..Path::default() };
    for (name, config) in configs() {
        let mut net = Net::new(vec![config.clone(), config], path, 7);
        let time = transfer(&mut net, 200_000, 600 * SECOND);
        println!("{name}: {time:?}");
    }
}

#[test]
fn bottleneck() {
    // 20 Mbit/s and 40 ms: 100 kB fit into the pipe, and as much into the queue.
    let path = Path { delay: 20 * MS, rate: Some(2_500_000), queue: 100_000, ..Path::default() };
    for scheduler in [Scheduler::Fifo, Scheduler::Fair] {
        for (name, config) in configs() {
            let config = Config { scheduler, ..config };
            let mut net = Net::new(vec![config.clone(), config], path, 3);
            let time = transfer(&mut net, 10 << 20, 60 * SECOND);
            let rate = (10 << 20) as f64 / time.as_secs_f64() / 2_500_000.0;
            println!("{name}: {:.0}% used, {} lost", rate * 100.0, net.dropped());
            assert!(rate > 0.7, "{name}: {time:?}");
        }
    }
}
