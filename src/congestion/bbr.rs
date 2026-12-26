// SPDX-License-Identifier: BSD-3-Clause
//
// Adapted from the BBR v3 release of google/bbr, by way of the Go implementation in
// yuhaiin. The copyright notices and the license are in LICENSE-BBR.

//! BBR version 3, after `net/ipv4/tcp_bbr3.c` of the release `bbr-v3-2026-09-16-01`.
//!
//! Units are bytes and bytes per second, not packets and fixed-point packets per
//! microsecond. Gains have 8 fractional bits.

use std::time::{Duration, Instant};

use super::{Ack, Controller, ControllerConfig, Lost, Sent};

const UNBOUNDED: u64 = u64::MAX;
/// 4 * ln(2), as the release approximates it.
const STARTUP_GAIN: u64 = 710;

/// What BBR does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BbrMode {
    /// Finds out the bandwidth.
    Startup,
    /// Empties the queue that this has made.
    Drain,
    /// Uses the bandwidth, and looks for more from time to time.
    ProbeBw(BbrPhase),
    /// Sends little, to measure the round trip without a queue.
    ProbeRtt,
}

/// The phases of [`BbrMode::ProbeBw`], in their order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BbrPhase {
    /// Makes room in the queue.
    Down,
    /// Sends at the bandwidth, with some room for others.
    Cruise,
    /// Fills the path, before it looks for more bandwidth.
    Refill,
    /// Sends faster, to find more bandwidth.
    Up,
}

/// The model that BBR has of the path.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BbrState {
    /// What it does.
    pub mode: BbrMode,
    /// The bandwidth that it uses.
    pub bandwidth: u64,
    /// The highest bandwidth that it has seen lately.
    pub max_bandwidth: u64,
    /// The lower bound of the bandwidth, after losses.
    pub bandwidth_lo: Option<u64>,
    /// The lower bound of the data in flight, after losses.
    pub inflight_lo: Option<u64>,
    /// The most data in flight without too many losses.
    pub inflight_hi: Option<u64>,
    /// The shortest round trip.
    pub min_rtt: Option<Duration>,
    /// How fast it sends, relative to the bandwidth.
    pub pacing_gain: f64,
    /// The number of round trips so far.
    pub round: u64,
}

/// What the acknowledgements that arrive are for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AckPhase {
    Init,
    Refilling,
    Starting,
    Feedback,
    Stopping,
}

/// What to go back to if a loss was not one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Undo {
    Nothing,
    Startup,
    ProbeUp,
}

pub(super) struct Bbr {
    config: ControllerConfig,
    mode: BbrMode,
    ack_phase: AckPhase,
    window: u64,
    initial: u64,
    prior_window: u64,
    rate: u64,
    bw_hi: [u64; 2],
    bw_lo: u64,
    inflight_lo: u64,
    inflight_hi: u64,
    bw_latest: u64,
    inflight_latest: u64,
    round: u64,
    next_round: u64,
    loss_round_delivered: u64,
    round_start: bool,
    loss_round_start: bool,
    loss_in_round: bool,
    loss_events: u32,
    full_reached: bool,
    full_now: bool,
    full_bw: u64,
    full_rounds: u32,
    drain_rounds: u32,
    gain: u64,
    window_gain: u64,
    min_rtt: Option<Duration>,
    probe_min: Option<Duration>,
    min_stamp: Option<Instant>,
    probe_stamp: Option<Instant>,
    probe_done: Option<Instant>,
    probe_round: u64,
    idle_restart: bool,
    seen_rtt: bool,
    cycle_stamp: Option<Instant>,
    probe_wait: Duration,
    rounds_since_probe: u64,
    probe_samples: bool,
    prev_too_high: bool,
    stopped_risk: bool,
    up_rounds: u32,
    up_count: u64,
    up_acks: u64,
    extra: [u64; 2],
    extra_index: usize,
    extra_rounds: u32,
    ack_epoch: Option<Instant>,
    ack_epoch_bytes: u64,
    recovery: bool,
    timeout_recovery: bool,
    undo_bw_lo: u64,
    undo_inflight_lo: u64,
    undo_inflight_hi: u64,
    undo: Undo,
    random: u64,
}

/// `v * gain / denominator`, or the largest number if that is too large.
fn mul_div(v: u64, gain: u64, denominator: u64) -> u64 {
    u64::try_from(u128::from(v) * u128::from(gain) / u128::from(denominator)).unwrap_or(UNBOUNDED)
}

fn scaled(v: u64, gain: u64) -> u64 {
    mul_div(v, gain, 256)
}

/// One percent less than the bandwidth, so that queues can drain.
fn margin_rate(bw: u64, gain: u64) -> u64 {
    mul_div(scaled(bw, gain), 99, 100)
}

/// More than 2% of what was in flight.
fn loss_too_high(lost: u64, flight: u64) -> bool {
    lost > 0 && flight > 0 && lost > scaled(flight, 5)
}

fn bound(v: u64) -> Option<u64> {
    (v != UNBOUNDED).then_some(v)
}

impl Bbr {
    pub fn new(config: ControllerConfig) -> Self {
        let initial = config.initial_window();
        let mut bbr = Bbr {
            mode: BbrMode::Startup,
            ack_phase: AckPhase::Init,
            window: initial,
            initial,
            prior_window: 0,
            rate: 1,
            bw_hi: [0; 2],
            bw_lo: UNBOUNDED,
            inflight_lo: UNBOUNDED,
            inflight_hi: UNBOUNDED,
            bw_latest: 0,
            inflight_latest: 0,
            round: 0,
            next_round: 0,
            loss_round_delivered: 1,
            round_start: false,
            loss_round_start: false,
            loss_in_round: false,
            loss_events: 0,
            full_reached: false,
            full_now: false,
            full_bw: 0,
            full_rounds: 0,
            drain_rounds: 0,
            gain: STARTUP_GAIN,
            window_gain: 512,
            min_rtt: None,
            probe_min: None,
            min_stamp: None,
            probe_stamp: None,
            probe_done: None,
            probe_round: 0,
            idle_restart: false,
            seen_rtt: false,
            cycle_stamp: None,
            probe_wait: Duration::ZERO,
            rounds_since_probe: 0,
            probe_samples: false,
            prev_too_high: false,
            stopped_risk: false,
            up_rounds: 0,
            up_count: UNBOUNDED,
            up_acks: 0,
            extra: [0; 2],
            extra_index: 0,
            extra_rounds: 0,
            ack_epoch: None,
            ack_epoch_bytes: 0,
            recovery: false,
            timeout_recovery: false,
            undo_bw_lo: 0,
            undo_inflight_lo: 0,
            undo_inflight_hi: 0,
            undo: Undo::Nothing,
            random: config.seed | 1,
            config,
        };
        bbr.set_initial_rate(config.initial_rtt);
        bbr
    }

    fn set_initial_rate(&mut self, rtt: Duration) {
        let rate = self.initial as f64 / rtt.as_secs_f64().max(1e-9) * STARTUP_GAIN as f64 / 256.0 * 0.99;
        self.rate = (rate as u64).max(1);
    }

    fn random(&mut self, below: u64) -> u64 {
        // xorshift64*
        self.random ^= self.random >> 12;
        self.random ^= self.random << 25;
        self.random ^= self.random >> 27;
        mul_div(self.random.wrapping_mul(0x2545_f491_4f6c_dd1d), below, UNBOUNDED).min(below - 1)
    }

    fn max_bw(&self) -> u64 {
        self.bw_hi[0].max(self.bw_hi[1])
    }

    fn bandwidth(&self) -> u64 {
        self.max_bw().min(self.bw_lo)
    }

    fn minimum(&self) -> u64 {
        (4 * self.config.mss).min(self.config.max_window)
    }

    fn save_recovery(&mut self) {
        if !self.recovery {
            self.prior_window = self.window;
            self.undo_bw_lo = self.bw_lo;
            self.undo_inflight_lo = self.inflight_lo;
            self.undo_inflight_hi = self.inflight_hi;
            self.undo = Undo::Nothing;
        }
        self.recovery = true;
    }

    // The model of the path.

    fn bdp(&self, bw: u64, gain: u64) -> u64 {
        let Some(min_rtt) = self.min_rtt else { return self.initial };
        let mss = self.config.mss;
        let packets = (bw as f64 * min_rtt.as_secs_f64() * gain as f64 / 256.0 / mss as f64).ceil();
        if packets >= (self.config.max_window / mss) as f64 {
            self.config.max_window
        } else {
            packets as u64 * mss
        }
    }

    /// How much is sent at once. This comes from the pacing, and does not depend on
    /// what a device can do.
    fn batch_bytes(&self) -> u64 {
        let mss = self.config.mss;
        let bytes = (self.rate as f64 * self.config.pacing_quantum.as_secs_f64()) as u64;
        (bytes / mss * mss).clamp(mss, self.config.max_burst_packets * mss)
    }

    fn quantize(&self, n: u64) -> u64 {
        let mut n = n.max(3 * self.batch_bytes()).max(self.minimum());
        if self.mode == BbrMode::ProbeBw(BbrPhase::Up) {
            n += 2 * self.config.mss;
        }
        n.min(self.config.max_window)
    }

    fn inflight(&self, bw: u64, gain: u64) -> u64 {
        self.quantize(self.bdp(bw, gain))
    }

    fn probe_window(&self) -> u64 {
        self.bdp(self.bandwidth(), 128).max(self.minimum()).min(self.config.max_window)
    }

    /// The upper bound, with some room for others.
    fn headroom(&self) -> u64 {
        if self.inflight_hi == UNBOUNDED {
            return UNBOUNDED;
        }
        let reserve = scaled(self.inflight_hi, 38).max(self.config.mss);
        self.inflight_hi.saturating_sub(reserve).max(self.minimum())
    }

    /// What will be in the network when the next packet is sent.
    fn in_network(&self, e: &Ack, mut flight: u64) -> u64 {
        if self.gain > 256 {
            flight += self.batch_bytes();
        }
        flight.saturating_sub((self.bandwidth() as f64 * e.pacing_delay.as_secs_f64()) as u64)
    }

    fn set_window(&mut self, fresh: u64) {
        if fresh > 0 {
            let extra = self.extra[0].max(self.extra[1]).min((self.bandwidth() as f64 * 0.1) as u64);
            let target = (self.bdp(self.bandwidth(), self.window_gain) + extra).min(self.config.max_window);
            let target = self.quantize(target);
            if self.full_reached {
                self.window = (self.window + fresh).min(target);
            } else if self.window < target || self.window < 2 * self.initial {
                self.window += fresh;
            }
            self.window = self.window.max(self.minimum());
        }
        if self.mode == BbrMode::ProbeRtt {
            self.window = self.window.min(self.probe_window());
        }
        let cap = match self.mode {
            BbrMode::ProbeBw(BbrPhase::Cruise) | BbrMode::ProbeRtt => self.headroom(),
            BbrMode::ProbeBw(_) => self.inflight_hi,
            _ => UNBOUNDED,
        };
        let cap = cap.min(self.inflight_lo).max(self.minimum());
        self.window = self.window.min(cap).min(self.config.max_window);
    }

    /// Measures by how much acknowledgements come in bursts.
    fn update_ack_aggregation(&mut self, now: Instant, fresh: u64) {
        if self.round_start {
            self.extra_rounds += 1;
            if self.extra_rounds >= if self.full_reached { 5 } else { 1 } {
                self.extra_rounds = 0;
                self.extra_index ^= 1;
                self.extra[self.extra_index] = 0;
            }
        }
        let mut expected = self.ack_epoch.map_or(0, |epoch| {
            (self.bandwidth() as f64 * now.saturating_duration_since(epoch).as_secs_f64()) as u64
        });
        if self.ack_epoch.is_none()
            || self.ack_epoch_bytes <= expected
            || self.ack_epoch_bytes + fresh >= (1 << 20) * self.config.mss
        {
            self.ack_epoch_bytes = 0;
            self.ack_epoch = Some(now);
            expected = 0;
        }
        self.ack_epoch_bytes += fresh;
        let excess = self.ack_epoch_bytes.saturating_sub(expected).min(self.window);
        let extra = &mut self.extra[self.extra_index];
        *extra = excess.max(*extra);
    }

    fn adapt_lower_bounds(&mut self) {
        if self.is_probing() || !self.loss_in_round {
            return;
        }
        if self.bw_lo == UNBOUNDED {
            self.bw_lo = self.max_bw();
        }
        if self.inflight_lo == UNBOUNDED {
            self.inflight_lo = self.window;
        }
        self.bw_lo = scaled(self.bw_lo, 180).max(self.bw_latest).max(1);
        self.inflight_lo = scaled(self.inflight_lo, 180).max(self.inflight_latest);
    }

    fn reset_signals(&mut self) {
        (self.loss_in_round, self.bw_latest, self.inflight_latest) = (false, 0, 0);
    }

    fn reset_lower(&mut self) {
        (self.bw_lo, self.inflight_lo) = (UNBOUNDED, UNBOUNDED);
    }

    fn reset_full(&mut self) {
        (self.full_bw, self.full_rounds, self.full_now) = (0, 0, false);
    }

    fn update_gains(&mut self) {
        (self.gain, self.window_gain) = match self.mode {
            BbrMode::Startup => (STARTUP_GAIN, 512),
            BbrMode::Drain => (128, 512),
            BbrMode::ProbeBw(BbrPhase::Up) => (320, 576),
            BbrMode::ProbeBw(BbrPhase::Down) => (232, 512),
            BbrMode::ProbeBw(_) => (256, 512),
            BbrMode::ProbeRtt => (256, 256),
        };
    }

    fn update_min_rtt(&mut self, e: &Ack) {
        let probe_stamp = *self.probe_stamp.get_or_insert(e.now);
        let min_stamp = *self.min_stamp.get_or_insert(e.now);
        let expired = e.now.saturating_duration_since(probe_stamp) > Duration::from_secs(5);
        if let Some(rtt) = e.rtt
            && (expired || self.probe_min.is_none_or(|min| rtt < min))
        {
            self.probe_min = Some(rtt);
            self.probe_stamp = Some(e.now);
        }
        if let Some(probe_min) = self.probe_min
            && (self.min_rtt.is_none_or(|min| probe_min <= min)
                || e.now.saturating_duration_since(min_stamp) > Duration::from_secs(10))
        {
            self.min_rtt = Some(probe_min);
            self.min_stamp = self.probe_stamp;
        }
        if expired && !self.idle_restart && self.mode != BbrMode::ProbeRtt {
            self.prior_window = self.prior_window.max(self.window);
            self.mode = BbrMode::ProbeRtt;
            self.probe_done = None;
            self.ack_phase = AckPhase::Stopping;
            self.next_round = e.delivered;
        }
        if self.mode == BbrMode::ProbeRtt {
            match self.probe_done {
                None if e.bytes_in_flight <= self.probe_window() => {
                    self.probe_done = Some(e.now + Duration::from_millis(200));
                    self.probe_round = self.round;
                    self.next_round = e.delivered;
                }
                Some(done) if e.now > done && self.round > self.probe_round => {
                    self.finish_probe_rtt(e.now, e.delivered);
                }
                _ => {}
            }
        }
        if e.newly_delivered > 0 || e.acked_bytes > 0 {
            self.idle_restart = false;
        }
    }

    fn finish_probe_rtt(&mut self, now: Instant, delivered: u64) {
        self.probe_stamp = Some(now);
        self.window = self.window.max(self.prior_window);
        self.reset_lower();
        if self.full_reached {
            self.start_down(now, delivered);
            self.mode = BbrMode::ProbeBw(BbrPhase::Cruise);
        } else {
            self.mode = BbrMode::Startup;
        }
    }

    // The search for more bandwidth.

    fn is_probing(&self) -> bool {
        matches!(self.mode, BbrMode::Startup | BbrMode::ProbeBw(BbrPhase::Refill | BbrPhase::Up))
    }

    fn start_down(&mut self, now: Instant, delivered: u64) {
        self.reset_signals();
        self.up_count = UNBOUNDED;
        self.rounds_since_probe = self.random(2);
        self.probe_wait = Duration::from_secs(2) + Duration::from_nanos(self.random(1_000_000_000));
        self.cycle_stamp = Some(now);
        self.ack_phase = AckPhase::Stopping;
        self.next_round = delivered;
        self.mode = BbrMode::ProbeBw(BbrPhase::Down);
    }

    fn start_refill(&mut self, delivered: u64) {
        self.reset_lower();
        (self.up_rounds, self.up_acks) = (0, 0);
        self.stopped_risk = false;
        self.ack_phase = AckPhase::Refilling;
        self.next_round = delivered;
        self.mode = BbrMode::ProbeBw(BbrPhase::Refill);
    }

    fn raise_slope(&mut self) {
        let mss = self.config.mss;
        self.up_count = ((self.window >> self.up_rounds) / mss).max(1) * mss;
        self.up_rounds = (self.up_rounds + 1).min(30);
    }

    fn start_up(&mut self, e: &Ack) {
        self.ack_phase = AckPhase::Starting;
        self.next_round = e.delivered;
        self.cycle_stamp = Some(e.now);
        self.reset_full();
        self.full_bw = e.delivery_rate;
        self.mode = BbrMode::ProbeBw(BbrPhase::Up);
        self.raise_slope();
    }

    fn too_high(&mut self, now: Instant, delivered: u64, tx_in_flight: u64, app_limited: bool) {
        self.prev_too_high = true;
        self.probe_samples = false;
        if !app_limited {
            let target = self.inflight(self.bandwidth(), 256).min(self.window);
            self.inflight_hi = scaled(target, 180).max(tx_in_flight);
        }
        if self.mode == BbrMode::ProbeBw(BbrPhase::Up) {
            self.undo = Undo::ProbeUp;
            self.start_down(now, delivered);
        }
    }

    /// Returns whether another search has begun.
    fn adapt_upper(&mut self, e: &Ack, fresh: u64) -> bool {
        let probe_bw = matches!(self.mode, BbrMode::ProbeBw(_));
        if self.ack_phase == AckPhase::Starting && self.round_start {
            self.ack_phase = AckPhase::Feedback;
        }
        if self.ack_phase == AckPhase::Stopping && self.round_start {
            self.probe_samples = false;
            self.ack_phase = AckPhase::Init;
            if probe_bw && !e.app_limited && self.bw_hi[1] > 0 {
                self.bw_hi = [self.bw_hi[1], 0];
            }
            if probe_bw && self.stopped_risk && !self.prev_too_high {
                self.start_refill(e.delivered);
                return true;
            }
        }
        if loss_too_high(e.sample_lost, e.tx_in_flight) {
            if self.probe_samples {
                self.too_high(e.now, e.delivered, e.tx_in_flight, e.app_limited);
            }
        } else if self.inflight_hi != UNBOUNDED {
            self.inflight_hi = self.inflight_hi.max(e.tx_in_flight);
            if self.mode == BbrMode::ProbeBw(BbrPhase::Up)
                && e.cwnd_limited
                && self.window >= self.inflight_hi
            {
                self.up_acks += fresh;
                if self.up_acks >= self.up_count {
                    let growth = self.up_acks / self.up_count;
                    self.up_acks %= self.up_count;
                    self.inflight_hi =
                        (self.inflight_hi + growth * self.config.mss).min(self.config.max_window);
                }
                if self.round_start {
                    self.raise_slope();
                }
            }
        }
        false
    }

    /// Begins to search if it is time to, or if Reno would have had a loss by now.
    fn time_to_probe(&mut self, e: &Ack) -> bool {
        let inflight = self.inflight(self.bandwidth(), 256).min(self.window);
        let rounds = (inflight / self.config.mss).clamp(1, 63);
        let waited = self.cycle_stamp.map_or(Duration::MAX, |at| e.now.saturating_duration_since(at));
        let due = waited > self.probe_wait || self.rounds_since_probe >= rounds;
        if due {
            self.start_refill(e.delivered);
        }
        due
    }

    fn update_cycle(&mut self, e: &Ack, fresh: u64) {
        if self.adapt_upper(e, fresh) {
            return;
        }
        let BbrMode::ProbeBw(phase) = self.mode else { return };
        let flight = self.in_network(e, e.prior_in_flight);
        match phase {
            BbrPhase::Cruise => _ = self.time_to_probe(e),
            BbrPhase::Refill => {
                if self.round_start {
                    self.probe_samples = true;
                    self.start_up(e);
                }
            }
            BbrPhase::Up => {
                let mut done = false;
                if self.prev_too_high && flight >= self.inflight_hi {
                    self.stopped_risk = true;
                    done = true;
                } else if e.cwnd_limited && self.window >= self.inflight_hi {
                    self.reset_full();
                    self.full_bw = e.delivery_rate;
                } else if self.full_now {
                    done = true;
                }
                if done {
                    self.prev_too_high = false;
                    self.start_down(e.now, e.delivered);
                }
            }
            BbrPhase::Down => {
                if !self.time_to_probe(e)
                    && flight <= self.headroom()
                    && flight <= self.inflight(self.max_bw(), 256)
                {
                    self.inflight_lo = self.inflight_lo.min(self.inflight_hi);
                    self.mode = BbrMode::ProbeBw(BbrPhase::Cruise);
                }
            }
        }
    }
}

impl Controller for Bbr {
    fn on_sent(&mut self, e: &Sent) {
        self.probe_stamp.get_or_insert(e.now);
        self.min_stamp.get_or_insert(e.now);
        if !(e.idle_restart && e.app_limited) {
            return;
        }
        self.idle_restart = true;
        self.ack_epoch = Some(e.now);
        self.ack_epoch_bytes = 0;
        if self.mode == BbrMode::ProbeRtt && self.probe_done.is_some_and(|done| e.now > done) {
            self.finish_probe_rtt(e.now, e.delivered);
            self.update_gains();
        }
        if matches!(self.mode, BbrMode::ProbeBw(_)) {
            self.rate = margin_rate(self.bandwidth(), 256).max(1);
        }
    }

    fn on_ack(&mut self, e: &Ack) {
        let valid = e.delivery_rate > 0;
        let fresh = e.newly_delivered;
        self.round_start = valid && e.prior_delivered >= self.next_round;
        if self.round_start {
            self.round += 1;
            self.next_round = e.delivered;
            self.rounds_since_probe = (self.rounds_since_probe + 1).min(255);
        }
        self.loss_round_start = false;
        if valid && fresh > 0 {
            self.bw_latest = self.bw_latest.max(e.delivery_rate);
            self.inflight_latest = self.inflight_latest.max(e.sample_delivered);
            if e.prior_delivered >= self.loss_round_delivered {
                self.loss_round_delivered = e.delivered;
                self.loss_round_start = true;
            }
            if !e.app_limited || e.delivery_rate >= self.max_bw() {
                self.bw_hi[1] = self.bw_hi[1].max(e.delivery_rate);
            }
            self.loss_in_round |= e.lost_bytes > 0;
            if self.loss_round_start {
                self.adapt_lower_bounds();
                self.loss_in_round = false;
            }
            self.update_ack_aggregation(e.now, fresh);
        }
        if e.lost_bytes > 0 {
            self.loss_events = (self.loss_events + 1).min(15);
        }
        if !self.full_reached
            && self.loss_round_start
            && e.in_recovery
            && self.loss_events >= 6
            && loss_too_high(e.sample_lost, e.tx_in_flight)
        {
            self.full_reached = true;
            self.undo = Undo::Startup;
            self.inflight_hi = self.inflight(self.max_bw(), 256).max(self.inflight_latest);
        }
        if self.loss_round_start {
            self.loss_events = 0;
        }
        if valid && !e.app_limited && !self.full_now {
            if e.delivery_rate >= scaled(self.full_bw, 320) {
                self.reset_full();
                self.full_bw = e.delivery_rate;
            } else if self.round_start {
                self.full_rounds += 1;
                self.full_now = self.full_rounds >= 3;
                self.full_reached |= self.full_now;
            }
        }
        if self.mode == BbrMode::Startup && self.full_reached {
            self.mode = BbrMode::Drain;
            self.drain_rounds = 0;
            self.reset_signals();
        }
        if self.mode == BbrMode::Drain {
            self.drain_rounds += u32::from(self.round_start);
            if self.in_network(e, e.bytes_in_flight) <= self.inflight(self.max_bw(), 256)
                || self.drain_rounds > 3
            {
                self.start_down(e.now, e.delivered);
            }
        }
        if self.full_reached {
            self.update_cycle(e, fresh);
        }
        self.update_min_rtt(e);
        if e.recovery_done && self.recovery {
            if self.timeout_recovery {
                self.window = self.window.max(self.prior_window);
            }
            self.recovery = false;
            self.timeout_recovery = false;
        }
        self.update_gains();
        if !self.seen_rtt
            && let Some(rtt) = e.rtt
        {
            self.set_initial_rate(rtt);
            self.seen_rtt = true;
        }
        if self.bandwidth() > 0 {
            let candidate = margin_rate(self.bandwidth(), self.gain).max(1);
            if self.full_reached || candidate > self.rate {
                self.rate = candidate;
            }
        }
        self.set_window(fresh);
        if self.loss_round_start {
            self.bw_latest = e.delivery_rate;
            self.inflight_latest = e.sample_delivered;
        }
    }

    fn on_congestion(&mut self, _: Instant, _: u64) {
        self.save_recovery();
    }

    fn on_timeout(&mut self, _: Instant, _: u64) {
        self.save_recovery();
        self.timeout_recovery = true;
        self.reset_full();
        if !self.is_probing() && self.inflight_lo == UNBOUNDED {
            self.inflight_lo = self.window.max(self.prior_window);
        }
        self.window = self.config.mss;
    }

    fn on_lost(&mut self, e: &Lost) {
        self.save_recovery();
        if !self.loss_in_round {
            self.loss_round_delivered = e.delivered;
        }
        self.loss_in_round = true;
        if self.probe_samples && loss_too_high(e.sample_lost, e.tx_in_flight) {
            // The part of this packet at which the losses became too many, instead
            // of all that was in flight.
            let prior_flight = e.tx_in_flight.saturating_sub(e.lost_bytes);
            let prior_lost = e.sample_lost.saturating_sub(e.lost_bytes);
            let budget = (u128::from(prior_flight) * 5).div_ceil(256) as u64;
            let prefix = mul_div(budget.saturating_sub(prior_lost), 256, 251);
            self.too_high(e.now, e.delivered, prior_flight + prefix, e.app_limited);
        }
    }

    fn on_spurious_recovery(&mut self, _: Instant, delivered: u64) -> bool {
        self.reset_full();
        self.loss_in_round = false;
        self.loss_events = 0;
        self.loss_round_delivered = delivered;
        self.bw_lo = self.bw_lo.max(self.undo_bw_lo);
        self.inflight_lo = self.inflight_lo.max(self.undo_inflight_lo);
        self.inflight_hi = self.inflight_hi.max(self.undo_inflight_hi);
        match std::mem::replace(&mut self.undo, Undo::Nothing) {
            Undo::Startup => {
                self.full_reached = false;
                if self.mode != BbrMode::ProbeRtt {
                    self.mode = BbrMode::Startup;
                }
            }
            Undo::ProbeUp if self.mode != BbrMode::ProbeRtt => self.start_refill(delivered),
            _ => {}
        }
        self.recovery = false;
        self.timeout_recovery = false;
        self.window = self.window.max(self.prior_window);
        self.update_gains();
        self.set_window(0);
        true
    }

    fn set_mss(&mut self, mss: u64) {
        self.config.mss = mss;
        self.window = self.window.max(mss).min(self.config.max_window);
    }

    fn window(&self) -> u64 {
        self.window
    }

    fn pacing_rate(&self) -> Option<u64> {
        Some(self.rate.max(1))
    }

    fn limits_rate(&self) -> bool {
        self.mode == BbrMode::ProbeRtt
    }

    fn bbr(&self) -> Option<BbrState> {
        Some(BbrState {
            mode: self.mode,
            bandwidth: self.bandwidth(),
            max_bandwidth: self.max_bw(),
            bandwidth_lo: bound(self.bw_lo),
            inflight_lo: bound(self.inflight_lo),
            inflight_hi: bound(self.inflight_hi),
            min_rtt: self.min_rtt,
            pacing_gain: self.gain as f64 / 256.0,
            round: self.round,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    fn bbr() -> Bbr {
        Bbr::new(ControllerConfig::new(1000, 1 << 20))
    }

    /// One that knows its path: 100 kB/s, 100 ms.
    fn trained(phase: BbrPhase) -> Bbr {
        let mut c = bbr();
        c.mode = BbrMode::ProbeBw(phase);
        c.full_reached = true;
        c.bw_hi[1] = 100_000;
        (c.min_rtt, c.probe_min) = (Some(100 * MS), Some(100 * MS));
        c.window = 20_000;
        c.rate = 100_000;
        c.update_gains();
        c
    }

    fn phase(c: &Bbr) -> Option<BbrPhase> {
        if let BbrMode::ProbeBw(phase) = c.mode { Some(phase) } else { None }
    }

    #[test]
    fn goes_through_its_modes() {
        let mut c = bbr();
        let start = Instant::now();
        let mut delivered = 0;
        let mut ack = |c: &mut Bbr, ms: u32, rate, app_limited, rtt: u32, bytes_in_flight| {
            delivered += 10_000;
            c.on_ack(&Ack {
                acked_bytes: 10_000,
                newly_delivered: 10_000,
                prior_delivered: delivered - 10_000,
                delivered,
                delivery_rate: rate,
                rtt: Some(rtt * MS),
                bytes_in_flight,
                app_limited,
                ..Ack::new(start + ms * MS)
            });
        };
        for i in 0..4 {
            ack(&mut c, i * 100, 100_000, false, 100, 50_000);
        }
        assert_eq!(c.mode, BbrMode::Drain);
        ack(&mut c, 1000, 100_000, false, 110, 1000);
        assert!(phase(&c).is_some());
        let bandwidth = c.bandwidth();
        ack(&mut c, 2000, 1, true, 110, 1000);
        assert_eq!((c.bandwidth(), c.min_rtt), (bandwidth, Some(100 * MS)));
        ack(&mut c, 11_000, 100_000, false, 120, 1000);
        assert_eq!((c.mode, c.window), (BbrMode::ProbeRtt, c.probe_window()));
        assert!(c.limits_rate());
        ack(&mut c, 12_000, 100_000, false, 100, 1000);
        assert!(phase(&c).is_some());
    }

    #[test]
    fn slow_applications_do_not_change_the_model() {
        let mut c = bbr();
        let start = Instant::now();
        for i in 0..50 {
            c.on_ack(&Ack {
                acked_bytes: 1000,
                newly_delivered: 1000,
                prior_delivered: i * 1000,
                delivered: (i + 1) * 1000,
                sample_delivered: 1000,
                delivery_rate: if i == 0 { 100_000 } else { 1 },
                rtt: Some(100 * MS),
                app_limited: true,
                ..Ack::new(start + i as u32 * MS)
            });
        }
        assert_eq!((c.max_bw(), c.mode, c.full_reached), (100_000, BbrMode::Startup, false));
    }

    #[test]
    fn losses_bound_the_search_and_can_be_undone() {
        let mut c = trained(BbrPhase::Up);
        c.probe_samples = true;
        let now = Instant::now();
        let mut lost = Lost {
            now,
            lost_bytes: 1000,
            delivered: 10_000,
            sample_lost: 1000,
            tx_in_flight: 20_000,
            app_limited: false,
        };
        c.on_lost(&lost);
        assert_eq!((phase(&c), c.probe_samples), (Some(BbrPhase::Down), false));
        let hi = c.inflight_hi;
        assert!(hi < 20_000);
        lost.sample_lost = 2000;
        c.on_lost(&lost);
        assert_eq!(c.inflight_hi, hi, "it reacts only once");
        assert!(c.on_spurious_recovery(now, 10_000));
        assert_eq!((c.inflight_hi, phase(&c)), (UNBOUNDED, Some(BbrPhase::Refill)));
        assert!(c.window >= 20_000);
    }

    #[test]
    fn lower_bounds() {
        let mut c = trained(BbrPhase::Cruise);
        (c.bw_latest, c.inflight_latest, c.loss_in_round) = (60_000, 5000, true);
        c.adapt_lower_bounds();
        assert_eq!((c.bw_lo, c.inflight_lo), (70_312, 14_062));
        (c.bw_latest, c.inflight_latest) = (80_000, 18_000);
        c.adapt_lower_bounds();
        assert!(c.bw_lo >= 80_000 && c.inflight_lo >= 18_000);
        for phase in [BbrPhase::Refill, BbrPhase::Up] {
            c.mode = BbrMode::ProbeBw(phase);
            c.reset_lower();
            c.adapt_lower_bounds();
            assert_eq!((c.bw_lo, c.inflight_lo), (UNBOUNDED, UNBOUNDED));
        }
    }

    #[test]
    fn searches_from_time_to_time() {
        let second = Duration::from_secs(1);
        let mut c = trained(BbrPhase::Cruise);
        let now = Instant::now();
        c.cycle_stamp = Some(now);
        c.probe_wait = 3 * second;
        c.rounds_since_probe = 9;
        assert!(!c.time_to_probe(&Ack::new(now + second)));
        c.rounds_since_probe = 10;
        assert!(c.time_to_probe(&Ack { delivered: 10_000, ..Ack::new(now + second) }));
        assert_eq!(phase(&c), Some(BbrPhase::Refill));

        c.round_start = true;
        let e = Ack { delivered: 20_000, delivery_rate: 100_000, ..Ack::new(now + second) };
        c.update_cycle(&e, 1000);
        assert_eq!((phase(&c), c.probe_samples), (Some(BbrPhase::Up), true));
        (c.full_now, c.round_start) = (true, false);
        c.update_cycle(&e, 1000);
        assert_eq!(phase(&c), Some(BbrPhase::Down));
        assert!((2 * second..3 * second).contains(&c.probe_wait));
        (c.rounds_since_probe, c.full_now) = (0, false);
        c.update_cycle(&Ack { prior_in_flight: 1000, ..Ack::new(e.now) }, 1000);
        assert_eq!(phase(&c), Some(BbrPhase::Cruise));

        (c.cycle_stamp, c.probe_wait, c.rounds_since_probe) = (Some(now), 2 * second, 0);
        assert!(c.time_to_probe(&Ack::new(now + 3 * second)));
    }

    #[test]
    fn upper_bound_grows_faster_with_each_round() {
        let mut c = trained(BbrPhase::Up);
        c.inflight_hi = 20_000;
        c.raise_slope();
        let first = c.up_count;
        c.raise_slope();
        assert!(c.up_count < first);
        c.up_count = 1000;
        c.adapt_upper(&Ack { cwnd_limited: true, tx_in_flight: 20_000, ..Ack::new(Instant::now()) }, 2000);
        assert_eq!(c.inflight_hi, 22_000);
    }

    #[test]
    fn many_losses_end_the_startup() {
        let mut c = bbr();
        c.min_rtt = Some(100 * MS);
        (c.next_round, c.loss_round_delivered, c.loss_in_round) = (20_000, 10_000, true);
        let start = Instant::now();
        for i in 0..6 {
            assert!(!c.full_reached);
            let prior_delivered = if i == 5 { 10_000 } else { i * 1000 };
            c.on_ack(&Ack {
                newly_delivered: 1000,
                acked_bytes: 1000,
                prior_delivered,
                delivered: prior_delivered + 1000,
                sample_delivered: 1000,
                lost_bytes: 1000,
                sample_lost: 6000,
                tx_in_flight: 100_000,
                bytes_in_flight: 100_000,
                delivery_rate: 100_000,
                rtt: Some(100 * MS),
                in_recovery: true,
                ..Ack::new(start + i as u32 * MS)
            });
        }
        assert_eq!((c.full_reached, c.mode), (true, BbrMode::Drain));
        assert_ne!(c.inflight_hi, UNBOUNDED);
    }

    #[test]
    fn stays_within_the_window() {
        let mut c = Bbr::new(ControllerConfig::new(1000, 2000));
        let start = Instant::now();
        for i in 0..20 {
            c.on_ack(&Ack {
                acked_bytes: 1000,
                newly_delivered: 1000,
                delivered: (i + 1) * 1000,
                prior_delivered: i * 1000,
                sample_delivered: 1000,
                rtt: Some(MS),
                delivery_rate: 100_000,
                ..Ack::new(start + Duration::from_secs(i))
            });
            assert!((1000..=2000).contains(&c.window));
        }
        c.on_timeout(start, 2000);
        assert!((1000..=2000).contains(&c.window));

        assert_eq!((scaled(UNBOUNDED, 256), scaled(UNBOUNDED, 512)), (UNBOUNDED, UNBOUNDED));
        assert_eq!((scaled(1000, 128), margin_rate(100_000, 256)), (500, 99_000));
        assert!((0..1000).all(|_| c.random(2) < 2));
    }

    #[test]
    fn bursts_of_acknowledgements() {
        let mut c = trained(BbrPhase::Cruise);
        let now = Instant::now();
        c.update_ack_aggregation(now, 1000);
        c.update_ack_aggregation(now, 8000);
        assert_eq!(c.extra.into_iter().max(), Some(9000));
        c.round_start = true;
        for i in 1..=10 {
            c.update_ack_aggregation(now + Duration::from_secs(i), 1000);
        }
        assert!(c.extra.into_iter().all(|v| v <= 1000));
    }

    #[test]
    fn idle_connections_leave_probe_rtt() {
        let mut c = trained(BbrPhase::Cruise);
        let start = Instant::now();
        c.mode = BbrMode::ProbeRtt;
        (c.window, c.prior_window, c.probe_done) = (4000, 20_000, Some(start));
        c.on_sent(&Sent {
            now: start + Duration::from_secs(1),
            bytes: 1000,
            bytes_in_flight: 0,
            delivered: 10_000,
            app_limited: true,
            idle_restart: true,
            retransmission: false,
        });
        assert_eq!((phase(&c), c.window, c.rate), (Some(BbrPhase::Cruise), 20_000, 99_000));
        c.inflight_hi = 6000;
        assert_eq!(c.headroom(), 5000);
    }
}
