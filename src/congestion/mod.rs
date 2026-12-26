//! How fast connections send.
//!
//! A [`Controller`] belongs to one connection. Sizes and windows are in bytes, and
//! rates in bytes per second.

mod bbr;
mod cubic;
mod hystart;
mod reno;

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use bbr::{BbrMode, BbrPhase, BbrState};

/// The most credit that a paced connection can collect, by not sending.
pub(crate) const PACING_QUANTUM: Duration = Duration::from_millis(1);
/// The most packets that a connection sends at once.
pub(crate) const MAX_BURST_PACKETS: usize = 64;

/// What a controller has to know about its connection.
#[derive(Clone, Copy, Debug)]
pub struct ControllerConfig {
    /// The most data in a segment.
    pub mss: u64,
    /// The size of the send buffer. A larger window is of no use.
    pub max_window: u64,
    /// What to assume about the round trip, until it was measured.
    pub initial_rtt: Duration,
    /// How far ahead of its pace a connection can be.
    pub pacing_quantum: Duration,
    /// How many packets a connection sends at most at once.
    pub max_burst_packets: u64,
    /// For random decisions.
    pub seed: u64,
}

impl ControllerConfig {
    /// A configuration with the values that the stack uses.
    pub fn new(mss: u64, max_window: u64) -> Self {
        ControllerConfig {
            mss,
            max_window,
            initial_rtt: Duration::from_millis(100),
            pacing_quantum: PACING_QUANTUM,
            max_burst_packets: MAX_BURST_PACKETS as u64,
            seed: 0,
        }
    }

    /// The initial window of RFC 6928.
    pub fn initial_window(&self) -> u64 {
        (10 * self.mss).min((2 * self.mss).max(14_600)).min(self.max_window)
    }
}

/// A segment was sent.
#[derive(Clone, Copy, Debug)]
pub struct Sent {
    /// When.
    pub now: Instant,
    /// Its size.
    pub bytes: u64,
    /// What was in flight before.
    pub bytes_in_flight: u64,
    /// What was delivered so far.
    pub delivered: u64,
    /// Whether the application did not provide enough data to fill the window.
    pub app_limited: bool,
    /// Whether nothing was in flight before.
    pub idle_restart: bool,
    /// Whether the data was sent before.
    pub retransmission: bool,
}

/// An acknowledgement arrived.
#[derive(Clone, Copy, Debug)]
pub struct Ack {
    /// When.
    pub now: Instant,
    /// By how much it advanced the cumulative acknowledgement.
    pub acked_bytes: u64,
    /// What it has newly delivered, including by selective acknowledgements.
    pub newly_delivered: u64,
    /// What was in flight before.
    pub prior_in_flight: u64,
    /// What is in flight now.
    pub bytes_in_flight: u64,
    /// What was delivered so far.
    pub delivered: u64,
    /// What was delivered when the segment that the sample is of was sent.
    pub prior_delivered: u64,
    /// The rate at which data was delivered since then, or 0 if there is no sample.
    pub delivery_rate: u64,
    /// How much was delivered since then.
    pub sample_delivered: u64,
    /// How much was lost since then.
    pub sample_lost: u64,
    /// What was in flight then, including the segment.
    pub tx_in_flight: u64,
    /// What was lost since the last acknowledgement.
    pub lost_bytes: u64,
    /// The round trip time, if it could be measured.
    pub rtt: Option<Duration>,
    /// The cumulative acknowledgement.
    pub ack: u32,
    /// The next sequence number to be sent.
    pub next_seq: u32,
    /// Whether the window was what kept the connection from sending more.
    pub cwnd_limited: bool,
    /// How long until the pace allows the next segment.
    pub pacing_delay: Duration,
    /// Whether the application did not provide enough data at the time of the sample.
    pub app_limited: bool,
    /// Whether the connection recovers from a loss.
    pub in_recovery: bool,
    /// Whether this has ended the recovery.
    pub recovery_done: bool,
}

impl Ack {
    /// An event in which nothing happened.
    pub fn new(now: Instant) -> Self {
        Ack {
            now,
            acked_bytes: 0,
            newly_delivered: 0,
            prior_in_flight: 0,
            bytes_in_flight: 0,
            delivered: 0,
            prior_delivered: 0,
            delivery_rate: 0,
            sample_delivered: 0,
            sample_lost: 0,
            tx_in_flight: 0,
            lost_bytes: 0,
            rtt: None,
            ack: 0,
            next_seq: 0,
            cwnd_limited: false,
            pacing_delay: Duration::ZERO,
            app_limited: false,
            in_recovery: false,
            recovery_done: false,
        }
    }
}

/// A segment was found to be lost.
#[derive(Clone, Copy, Debug)]
pub struct Lost {
    /// When.
    pub now: Instant,
    /// Its size.
    pub lost_bytes: u64,
    /// What was delivered so far.
    pub delivered: u64,
    /// What was lost since it was sent, including itself.
    pub sample_lost: u64,
    /// What was in flight when it was sent, including itself.
    pub tx_in_flight: u64,
    /// Whether the application did not provide enough data then.
    pub app_limited: bool,
}

/// Decides how much, and how fast, a connection sends.
pub trait Controller: Send {
    /// A segment was sent.
    fn on_sent(&mut self, _: &Sent) {}
    /// An acknowledgement arrived.
    fn on_ack(&mut self, ack: &Ack);
    /// A recovery begins, with this much in flight. Another loss of data that was
    /// already repaired also counts.
    fn on_congestion(&mut self, now: Instant, bytes_in_flight: u64);
    /// The peer did not answer in time.
    fn on_timeout(&mut self, now: Instant, bytes_in_flight: u64);
    /// A segment was found to be lost. This is called for each, besides
    /// [`on_congestion`](Self::on_congestion).
    fn on_lost(&mut self, _: &Lost) {}
    /// Everything that seemed to be lost was not. Returns whether this undid something.
    fn on_spurious_recovery(&mut self, _now: Instant, _delivered: u64) -> bool {
        false
    }
    /// The path takes only smaller segments.
    fn set_mss(&mut self, mss: u64);
    /// How much can be in flight.
    fn window(&self) -> u64;
    /// How many bytes to send in a second, or `None` to send whatever the window allows.
    fn pacing_rate(&self) -> Option<u64> {
        None
    }
    /// Whether it sends less on purpose, so that the rate says nothing about the path.
    fn limits_rate(&self) -> bool {
        false
    }
    /// The model of BBR, if this is it.
    fn bbr(&self) -> Option<BbrState> {
        None
    }
}

/// Makes a [`Controller`] for a new connection.
pub type ControllerFactory = Arc<dyn Fn(ControllerConfig) -> Box<dyn Controller> + Send + Sync>;

/// Which [`Controller`] connections use.
#[derive(Clone, Default)]
#[non_exhaustive]
pub enum CongestionControl {
    /// NewReno, RFC 5681, with HyStart++.
    Reno,
    /// CUBIC, RFC 9438, with HyStart++.
    #[default]
    Cubic,
    /// BBR version 3. It measures the path instead of filling its queues, and paces
    /// what it sends.
    Bbr,
    /// One from elsewhere.
    Custom(ControllerFactory),
}

impl CongestionControl {
    /// A controller for a new connection.
    pub fn build(&self, config: ControllerConfig) -> Box<dyn Controller> {
        match self {
            CongestionControl::Reno => Box::new(reno::Reno::new(config)),
            CongestionControl::Cubic => Box::new(cubic::Cubic::new(config)),
            CongestionControl::Bbr => Box::new(bbr::Bbr::new(config)),
            CongestionControl::Custom(factory) => factory(config),
        }
    }
}

impl fmt::Debug for CongestionControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CongestionControl::Reno => "Reno",
            CongestionControl::Cubic => "Cubic",
            CongestionControl::Bbr => "Bbr",
            CongestionControl::Custom(_) => "Custom",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controllers_react() {
        for kind in [CongestionControl::Reno, CongestionControl::Cubic, CongestionControl::Bbr] {
            let config = ControllerConfig::new(1460, 16 << 20);
            let mut c = kind.build(config);
            let (before, now) = (c.window(), Instant::now());
            assert_eq!(before, config.initial_window());
            let later = now + Duration::from_millis(10);
            c.on_sent(&Sent {
                now,
                bytes: 1460,
                bytes_in_flight: 0,
                delivered: 0,
                app_limited: false,
                idle_restart: true,
                retransmission: false,
            });
            c.on_ack(&Ack {
                acked_bytes: 1460,
                newly_delivered: 1460,
                delivered: 1460,
                sample_delivered: 1460,
                delivery_rate: 1_000_000,
                rtt: Some(Duration::from_millis(10)),
                ..Ack::new(later)
            });
            assert!(c.window() >= before, "{kind:?} shrank without a loss");
            c.on_congestion(later, before);
            c.on_timeout(later, before);
            assert_eq!(c.window(), 1460, "{kind:?}");
            c.set_mss(500);
            assert!(c.window() >= 500);
        }
    }
}
