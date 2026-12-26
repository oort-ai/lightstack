//! What the ways to send and to repair losses achieve on a link that is slow, far away
//! and loses packets. The link and its time are simulated, so the results depend neither
//! on the computer nor on chance.
//!
//! ```text
//! cargo bench --bench links
//! ```

#[path = "../tests/common/mod.rs"]
mod common;

use std::time::Duration;

use common::{MS, Net, Path, SECOND, Transfer};
use lightstack::congestion::CongestionControl;
use lightstack::{Config, LossRecovery};

/// 100 Mbit/s in bytes per second.
const RATE: u64 = 12_500_000;
/// The round trip time.
const RTT: Duration = Duration::from_millis(50);

fn path(loss: f64) -> Path {
    // The link can keep what fits into one round trip.
    Path { delay: RTT / 2, loss, rate: Some(RATE), queue: RATE as usize / 20, ..Path::default() }
}

fn configs() -> [(&'static str, Config); 4] {
    let config = |congestion_control, loss_recovery| Config {
        congestion_control,
        loss_recovery,
        ..Config::remote_tunnel()
    };
    [
        ("CUBIC", config(CongestionControl::Cubic, LossRecovery::Classic)),
        ("CUBIC, RACK-TLP", config(CongestionControl::Cubic, LossRecovery::RackTlp)),
        ("BBR", config(CongestionControl::Bbr, LossRecovery::Classic)),
        ("BBR, RACK-TLP", config(CongestionControl::Bbr, LossRecovery::RackTlp)),
    ]
}

/// Which part of the link a long transfer uses, after two seconds to start.
fn throughput(config: &Config, loss: f64, seconds: u32, seed: u64) -> f64 {
    let mut net = Net::new(vec![config.clone(), config.clone()], path(loss), seed);
    // Only data gets lost.
    net.set_path(false, Path { loss: 0.0, ..path(loss) });
    let (client, server) = net.connect(1, 80);
    let mut transfer = Transfer::new((1, client), (0, server), usize::MAX);
    let mut run = |net: &mut Net, time| {
        let end = net.now + time;
        while net.step(end) {
            transfer.poll(net);
        }
        transfer.received as f64
    };
    let before = run(&mut net, 2 * SECOND);
    (run(&mut net, seconds * SECOND) - before) / (RATE as f64 * f64::from(seconds))
}

/// How long answers of 20 KB take, from the first to the last byte that is sent: the
/// average, and what 99 % of them stay below. Losses at their end are the hard part.
fn answers(config: &Config, loss: f64, count: usize) -> (Duration, Duration) {
    let mut net = Net::new(vec![config.clone(), config.clone()], path(loss), 1);
    net.set_path(false, Path { loss: 0.0, ..path(loss) });
    let (client, server) = net.connect(1, 80);
    let mut times = Vec::new();
    for i in 1..=count {
        let start = net.now;
        let data = vec![1; 20_000];
        assert_eq!(net.hosts[1].tcp(net.now, client).unwrap().send(&data), Ok(data.len()));
        let (mut received, mut buf) = (0, vec![0; 1 << 16]);
        net.run(600 * SECOND, |net| {
            let mut tcp = net.hosts[0].tcp(net.now, server).unwrap();
            while let Ok(n @ 1..) = tcp.recv(&mut buf) {
                received += n;
            }
            received == data.len()
        });
        times.push(net.now - start);
        // Not in step with anything.
        net.run_for(200 * MS + i as u32 % 7 * MS);
    }
    times.sort();
    (times.iter().sum::<Duration>() / count as u32, times[(count * 99).div_ceil(100) - 1])
}

fn main() {
    let bench = std::env::args().any(|arg| arg == "--bench");
    let (seconds, seeds, count) = if bench { (20, 3, 2000) } else { (1, 1, 5) };
    println!("Use of a link with 100 Mbit/s and a round trip time of 50 ms, by the losses");
    let losses = [0.0, 0.001, 0.01, 0.03];
    println!("{:<24}{}", "", losses.map(|loss| format!("{:>9.1} %", loss * 100.0)).concat());
    for (name, config) in configs() {
        let used = losses.map(|loss| {
            let all = (1..=seeds).map(|seed| throughput(&config, loss, seconds, seed));
            format!("{:>9.0} %", all.sum::<f64>() / seeds as f64 * 100.0)
        });
        println!("{name:<24}{}", used.concat());
    }
    println!("\nTime for answers of 20 KB with 2 % losses there");
    println!("{:<24}{:>11}{:>11}", "", "average", "99 %");
    for (name, config) in configs() {
        let (average, most) = answers(&config, 0.02, count);
        println!("{name:<24}{:>8} ms{:>8} ms", average.as_millis(), most.as_millis());
    }
}
