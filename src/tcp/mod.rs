//! TCP connections, RFC 9293.
//!
//! A [`Conn`] never looks at a clock and never calls anybody: whoever changes it
//! has to look at its state, its deadline and its events afterwards.

mod ack;
mod api;
mod input;
mod loss;
mod receive;
mod send;
mod timer;

use std::collections::VecDeque;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use crate::congestion::{BbrState, Controller, ControllerConfig};
use crate::error::Error;
use crate::memory::{Memory, Ring};
use crate::recovery::{Detector, LossRecovery, Segment};
use crate::shared::Shared;
use crate::wire::{SackBlock, TcpFlags, TcpOptions};

pub use api::{Reject, Tcp};
pub(crate) use input::Verdict;

/// What a connection costs without its data, including its place in tables.
pub(crate) const CONNECTION_CHARGE: usize = 2560;
const SEGMENT_CHARGE: usize = 160;
const MAX_SEGMENTS: usize = 16_384;
const MAX_EARLY: usize = 128;
/// What the list of these costs, if there are any.
const EARLY_CHARGE: usize = MAX_EARLY * size_of::<SackBlock>();
const MIN_RTO: Duration = Duration::from_secs(1);
const MAX_RTO: Duration = Duration::from_secs(60);
const MAX_RETRIES: u32 = 12;
/// The TCP header without options.
const HEADER: usize = 20;
const TIMESTAMPS_LEN: usize = 12;

/// The state of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TcpState {
    /// The peer wants to connect, and [`Tcp::confirm`] or [`Tcp::reject`] decides.
    Pending,
    /// This side wants to connect, and the peer did not answer yet.
    SynSent,
    /// The peer has yet to acknowledge that the connection was accepted.
    SynReceived,
    /// Data flows both ways.
    Established,
    /// This side has no more data, and the peer did not acknowledge all of it.
    FinWait1,
    /// The peer has everything, but is not done.
    FinWait2,
    /// The peer has no more data.
    CloseWait,
    /// Both sides are done at the same time.
    Closing,
    /// This side is done after the peer.
    LastAck,
    /// Both sides are done, and late packets may still arrive.
    TimeWait,
    /// The connection is over.
    Closed,
}

/// The addresses that tell connections apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FlowKey {
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

/// In fewer and larger pieces than the derived one, since every packet needs it.
impl Hash for FlowKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let ports = u32::from(self.local.port()) << 16 | u32::from(self.remote.port());
        match (self.local.ip(), self.remote.ip()) {
            (IpAddr::V4(local), IpAddr::V4(remote)) => {
                state.write_u64(u64::from(local.to_bits()) << 32 | u64::from(remote.to_bits()));
            }
            (local, remote) => {
                for ip in [local, remote] {
                    let bits = match ip {
                        IpAddr::V4(ip) => ip.to_bits().into(),
                        IpAddr::V6(ip) => ip.to_bits(),
                    };
                    state.write_u64((bits >> 64) as u64);
                    state.write_u64(bits as u64);
                }
            }
        }
        state.write_u32(ports);
    }
}

/// What to tell the application.
pub(crate) mod event {
    pub const INCOMING: u8 = 1;
    pub const CONNECTED: u8 = 2;
    pub const READABLE: u8 = 4;
    pub const WRITABLE: u8 = 8;
    pub const CLOSED: u8 = 16;
}

pub(crate) mod seg_flag {
    pub const SACKED: u8 = 1 << 0;
    pub const LOST: u8 = 1 << 1;
    pub const REPAIR: u8 = 1 << 2;
    pub const PMTU_REPAIR: u8 = 1 << 3;
    pub const APP_LIMITED: u8 = 1 << 4;
}

/// Data that was sent. The bytes stay in [`Conn::tx`].
///
/// Kept to a single 64-byte cache line so per-segment bookkeeping stays cheap.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SendSegment {
    /// Nanoseconds since [`Shared::epoch`].
    sent_ns: u64,
    // The state of the connection when it was sent, to measure the delivery rate.
    delivered: u64,
    delivered_at_ns: u64,
    first_flight_ns: u64,
    lost_before: u64,
    seq: u32,
    retransmit_end: u32,
    tx_in_flight: u32,
    len: u16,
    /// How much of it was counted as delivered.
    delivered_bytes: u16,
    transmissions: u16,
    /// SYN or FIN, for a segment without data.
    control: TcpFlags,
    flags: u8,
}

impl SendSegment {
    /// The sequence numbers that it takes.
    #[inline]
    fn size(&self) -> u32 {
        u32::from(self.len) + u32::from(self.control.0 != 0)
    }

    #[inline]
    fn end(&self) -> u32 {
        self.seq.wrapping_add(self.size())
    }

    #[inline]
    fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    #[inline]
    fn set_flag(&mut self, flag: u8, on: bool) {
        if on {
            self.flags |= flag;
        } else {
            self.flags &= !flag;
        }
    }

    #[inline]
    fn is_sacked(&self) -> bool {
        self.has(seg_flag::SACKED)
    }

    #[inline]
    fn is_lost(&self) -> bool {
        self.has(seg_flag::LOST)
    }

    #[inline]
    fn is_repair(&self) -> bool {
        self.has(seg_flag::REPAIR)
    }

    #[inline]
    fn is_pmtu_repair(&self) -> bool {
        self.has(seg_flag::PMTU_REPAIR)
    }

    #[inline]
    fn is_app_limited(&self) -> bool {
        self.has(seg_flag::APP_LIMITED)
    }

    pub fn describe(&self, epoch: Instant) -> Segment {
        Segment {
            range: SackBlock { start: self.seq, end: self.end() },
            sent: epoch + Duration::from_nanos(self.sent_ns),
            transmissions: u32::from(self.transmissions),
            retransmit_end: self.retransmit_end,
            sacked: self.is_sacked(),
            lost: self.is_lost(),
            repair: self.is_repair(),
            data: self.len > 0,
            pmtu_repair: self.is_pmtu_repair(),
        }
    }
}

/// The losses of a recovery. If the peer reports each as a duplicate, there were none.
#[derive(Default)]
struct Undo {
    ranges: [SackBlock; 16],
    count: usize,
    proof: u16,
    valid: bool,
}

/// Numbers about a connection.
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub struct TcpInfo {
    /// The state of the connection.
    pub state: TcpState,
    /// The smoothed round trip time, if it was measured.
    pub rtt: Option<Duration>,
    /// By how much it varies.
    pub rtt_variation: Duration,
    /// How long to wait for an acknowledgement.
    pub retransmission_timeout: Duration,
    /// How much can be in flight.
    pub congestion_window: u64,
    /// How fast to send, in bytes per second, if there is a limit.
    pub pacing_rate: Option<u64>,
    /// What is in flight.
    pub bytes_in_flight: u64,
    /// The most data in a segment.
    pub mss: usize,
    /// What the peer has got, in bytes.
    pub delivered: u64,
    /// What was found to be lost, in bytes.
    pub lost: u64,
    /// How many segments were sent again.
    pub retransmissions: u64,
    /// How many probes were sent for a loss at the end of the data.
    pub tail_probes: u64,
    /// How many recoveries turned out to be for nothing.
    pub spurious_recoveries: u64,
    /// What was not acknowledged yet, including what was not sent.
    pub send_queue: usize,
    /// What was not read yet.
    pub receive_queue: usize,
    /// How much the receive buffer may hold now.
    pub receive_limit: usize,
    /// How much the peer accepts.
    pub peer_window: u32,
    /// Whether selective acknowledgements are used.
    pub sack: bool,
    /// Whether timestamps are used.
    pub timestamps: bool,
    /// The model of BBR, if that is used.
    pub bbr: Option<BbrState>,
}

pub(crate) struct Conn {
    pub key: FlowKey,
    pub state: TcpState,
    pub error: Option<Error>,
    controller: Box<dyn Controller>,
    detector: Box<dyn Detector>,
    /// Whether the detector has to know of everything.
    watched: bool,
    seed: u64,

    // What is sent.
    iss: u32,
    snd_una: u32,
    snd_nxt: u32,
    snd_wl1: u32,
    snd_wl2: u32,
    peer_window: u32,
    peer_scale: Option<u8>,
    peer_mss: usize,
    path_mss: usize,
    sack: bool,
    timestamps: bool,
    /// Everything from `tx_base` on that was not acknowledged.
    tx: Ring,
    tx_base: u32,
    /// The part of it that was sent.
    segments: VecDeque<SendSegment>,
    /// How many of them the peer has.
    sacked_segments: usize,
    fin_sent: bool,
    in_flight: u64,
    /// No segment before this one has to be sent again.
    repair_from: Option<u32>,

    // How it is sent.
    delivered: u64,
    delivered_at: Instant,
    first_flight: Instant,
    lost: u64,
    lost_reported: u64,
    app_limited_until: u64,
    window_limited: bool,
    recovering: bool,
    recover: u32,
    undo: Undo,
    duplicates: u32,
    retries: u32,
    srtt: Option<Duration>,
    rttvar: Duration,
    rto: Duration,
    retransmissions: u64,
    tail_probes: u64,
    spurious_recoveries: u64,

    // What is received.
    rcv_nxt: u32,
    /// The right edge of the window that the peer knows.
    rcv_adv: u32,
    own_scale: u8,
    rx: Ring,
    /// What arrived out of order, in order and without any that touch. The data is
    /// behind the end of `rx`.
    early: Vec<SackBlock>,
    receive_limit: usize,
    consumed: usize,
    growth_at: Option<Instant>,
    fin_at: Option<u32>,
    recv_fin: bool,
    dsack: Option<SackBlock>,
    /// Where the latest of these are, the last one first.
    sack_recent: [u32; 4],
    sack_recent_count: usize,
    ack_pending: usize,
    ts_recent: u32,
    ts_recent_at: Instant,
    last_ack_sent: u32,
    challenged_at: Option<Instant>,

    // When to do something.
    rto_at: Option<Instant>,
    pace_at: Option<Instant>,
    send_at: Option<Instant>,
    ack_at: Option<Instant>,
    persist_at: Option<Instant>,
    persist_probes: u32,
    detector_at: Option<Instant>,
    renege_at: Option<Instant>,
    /// When the handshake, the closing or TIME-WAIT is over.
    end_at: Option<Instant>,
    last_active: Instant,
    keepalives: u32,

    // The application.
    read_closed: bool,
    write_closed: bool,
    /// It has more to send than there is room for.
    write_blocked: bool,
    write_signal: bool,
    /// Nobody has a handle any more.
    pub released: bool,
    pub events: u8,

    // The stack, which keeps track of these.
    pub output_waiting: bool,
    pub memory_waiting: bool,
    /// How many bytes it wants to send when it is its turn.
    pub turn: Option<usize>,
    pub listed: Listed,
}

/// In which lists of the stack a connection is.
#[derive(Default)]
pub(crate) struct Listed {
    pub flow: bool,
    pub pending: bool,
    pub events: bool,
    pub output: bool,
    pub memory: bool,
    pub turn: bool,
    pub time_wait: Option<u64>,
}

impl Conn {
    pub fn new(sh: &mut Shared, key: FlowKey, state: TcpState) -> Self {
        let now = sh.now;
        let ip = if key.local.is_ipv4() { 20 } else { 40 };
        let path_mss = sh.config.mtu - ip - HEADER;
        // Until the peer says something else.
        let peer_mss = if key.local.is_ipv4() { 536 } else { 1220 };
        // RFC 6528: a clock, so that later connections come later, and a secret.
        let clock = now.saturating_duration_since(sh.epoch).as_micros() as u64 / 4;
        let iss = (sh.hash(key) as u32).wrapping_add(clock as u32);
        let own_scale = (0..14).find(|s| sh.config.max_receive_buffer >> s <= 65_535).unwrap_or(14);
        let seed = sh.random();
        let mss = path_mss.min(peer_mss) as u64;
        let controller =
            ControllerConfig { seed, ..ControllerConfig::new(mss, sh.config.send_buffer as u64) };
        Conn {
            key,
            state,
            error: None,
            controller: sh.config.congestion_control.build(controller),
            watched: !matches!(sh.config.loss_recovery, LossRecovery::Classic),
            detector: sh.config.loss_recovery.build(),
            seed,
            iss,
            snd_una: iss,
            snd_nxt: iss,
            snd_wl1: 0,
            snd_wl2: iss,
            peer_window: 0,
            peer_scale: None,
            peer_mss,
            path_mss,
            sack: false,
            timestamps: false,
            tx: Ring::default(),
            tx_base: iss.wrapping_add(1),
            segments: VecDeque::new(),
            sacked_segments: 0,
            fin_sent: false,
            in_flight: 0,
            repair_from: None,
            delivered: 0,
            delivered_at: now,
            first_flight: now,
            lost: 0,
            lost_reported: 0,
            app_limited_until: 0,
            window_limited: false,
            recovering: false,
            recover: iss,
            undo: Undo::default(),
            duplicates: 0,
            retries: 0,
            srtt: None,
            rttvar: Duration::ZERO,
            rto: MIN_RTO,
            retransmissions: 0,
            tail_probes: 0,
            spurious_recoveries: 0,
            rcv_nxt: 0,
            rcv_adv: 0,
            own_scale,
            rx: Ring::default(),
            early: Vec::new(),
            receive_limit: sh.config.receive_buffer,
            consumed: 0,
            growth_at: None,
            fin_at: None,
            recv_fin: false,
            dsack: None,
            sack_recent: [0; 4],
            sack_recent_count: 0,
            ack_pending: 0,
            ts_recent: 0,
            ts_recent_at: now,
            last_ack_sent: 0,
            challenged_at: None,
            rto_at: None,
            pace_at: None,
            send_at: None,
            ack_at: None,
            persist_at: None,
            persist_probes: 0,
            detector_at: None,
            renege_at: None,
            end_at: None,
            last_active: now,
            keepalives: 0,
            read_closed: false,
            write_closed: false,
            write_blocked: false,
            write_signal: false,
            released: false,
            events: 0,
            output_waiting: false,
            memory_waiting: false,
            turn: None,
            listed: Listed::default(),
        }
    }

    /// Takes over what the peer's SYN says.
    fn negotiate(&mut self, sh: &Shared, seq: u32, window: u16, o: &TcpOptions) {
        if let Some(mss) = o.mss {
            self.peer_mss = usize::from(mss);
        }
        self.peer_scale = o.window_scale;
        if self.peer_scale.is_none() {
            self.own_scale = 0;
        }
        self.sack = o.sack_permitted;
        self.timestamps = sh.config.timestamps && o.timestamps.is_some();
        if let Some((value, _)) = o.timestamps {
            (self.ts_recent, self.ts_recent_at) = (value, sh.now);
        }
        self.rcv_nxt = seq.wrapping_add(1);
        self.rcv_adv = self.rcv_nxt.wrapping_add(self.receive_limit as u32);
        self.last_ack_sent = self.rcv_nxt;
        self.peer_window = window.into();
        self.snd_wl1 = seq;
        let config = ControllerConfig {
            seed: self.seed,
            ..ControllerConfig::new(self.mss() as u64, sh.config.send_buffer as u64)
        };
        self.controller = sh.config.congestion_control.build(config);
    }

    /// The most data in a segment.
    fn mss(&self) -> usize {
        // RFC 6691: the MSS says nothing about options.
        self.peer_mss.min(self.path_mss) - if self.timestamps { TIMESTAMPS_LEN } else { 0 }
    }

    /// The sequence number after all data from the application.
    fn data_end(&self) -> u32 {
        self.tx_base.wrapping_add(self.tx.len() as u32)
    }

    /// The same, with the FIN if there will be one.
    fn send_end(&self) -> u32 {
        self.data_end().wrapping_add(self.write_closed.into())
    }

    /// Whether the SYN of either side was not acknowledged.
    fn handshaking(&self) -> bool {
        matches!(self.state, TcpState::Pending | TcpState::SynSent | TcpState::SynReceived)
    }

    pub fn is_pending(&self) -> bool {
        self.handshaking()
    }

    /// The sequence number of the peer's SYN, before anything else has arrived.
    pub fn peer_isn(&self) -> u32 {
        self.rcv_nxt.wrapping_sub(1)
    }

    /// Whether the application can neither read nor write any more.
    fn orphaned(&self) -> bool {
        self.read_closed && self.write_closed
    }

    fn establish(&mut self, sh: &Shared) {
        self.state = if self.write_closed { TcpState::FinWait1 } else { TcpState::Established };
        self.end_at = None;
        self.last_active = sh.now;
        self.events |= event::CONNECTED;
        self.watch_teardown(sh);
    }

    /// A connection that nobody uses ends some time after the peer stopped to make
    /// progress. One that is half closed can take as long as it wants.
    fn watch_teardown(&mut self, sh: &Shared) {
        if self.orphaned() && !self.handshaking() && self.state != TcpState::TimeWait {
            self.end_at = Some(sh.now + sh.config.teardown_timeout);
        }
    }

    fn enter_time_wait(&mut self, sh: &Shared) {
        self.state = TcpState::TimeWait;
        self.end_at = Some(sh.now + sh.config.time_wait);
        (self.rto_at, self.persist_at, self.pace_at) = (None, None, None);
        (self.send_at, self.detector_at, self.renege_at) = (None, None, None);
    }

    /// Ends the connection, and frees everything but data that can still be read.
    pub fn finish(&mut self, sh: &mut Shared, error: Option<Error>) {
        if self.state == TcpState::Closed {
            return;
        }
        self.state = TcpState::Closed;
        self.error = error;
        sh.mem.release(self.segments.len() * SEGMENT_CHARGE);
        self.segments = VecDeque::new();
        self.sacked_segments = 0;
        self.tx.clear(&mut sh.mem);
        self.in_flight = 0;
        self.drop_early(&mut sh.mem);
        if self.released {
            self.rx.clear(&mut sh.mem);
        }
        (self.output_waiting, self.memory_waiting, self.turn) = (false, false, None);
        self.events |= event::CLOSED;
    }

    fn drop_early(&mut self, mem: &mut Memory) {
        if !self.early.is_empty() {
            self.early = Vec::new();
            mem.release(EARLY_CHARGE);
        }
        self.rx.discard_beyond(mem);
        self.sack_recent_count = 0;
    }

    fn info(&self) -> TcpInfo {
        TcpInfo {
            state: self.state,
            rtt: self.srtt,
            rtt_variation: self.rttvar,
            retransmission_timeout: self.rto,
            congestion_window: self.controller.window(),
            pacing_rate: self.controller.pacing_rate(),
            bytes_in_flight: self.in_flight,
            mss: self.mss(),
            delivered: self.delivered,
            lost: self.lost,
            retransmissions: self.retransmissions,
            tail_probes: self.tail_probes,
            spurious_recoveries: self.spurious_recoveries,
            send_queue: self.tx.len(),
            receive_queue: self.rx.len(),
            receive_limit: self.receive_limit,
            peer_window: self.peer_window,
            sack: self.sack,
            timestamps: self.timestamps,
            bbr: self.controller.bbr(),
        }
    }
}

/// What the application does. Afterwards, the stack has to look at the connection.
impl Conn {
    pub fn confirm(&mut self, sh: &mut Shared) -> Result<(), Error> {
        if self.state != TcpState::Pending {
            return Err(if self.state == TcpState::Closed {
                self.error.unwrap_or(Error::Closed)
            } else {
                Error::InvalidState
            });
        }
        self.state = TcpState::SynReceived;
        self.end_at = Some(sh.now + sh.config.handshake_timeout);
        self.pump(sh);
        Ok(())
    }

    /// Makes room for data, and returns how much there is.
    fn reserve_send(&mut self, sh: &mut Shared, wanted: usize) -> Result<usize, Error> {
        if self.state == TcpState::Closed {
            return Err(self.error.unwrap_or(Error::Closed));
        }
        if self.write_closed {
            return Err(Error::Closed);
        }
        let limit = sh.config.send_buffer;
        let room = self.tx.reserve(&mut sh.mem, wanted, limit, crate::memory::HEADROOM);
        if room < wanted {
            self.write_blocked = true;
            self.write_signal = true;
            self.memory_waiting = self.tx.len() + room < limit;
        } else {
            self.write_blocked = false;
            self.write_signal = false;
            self.memory_waiting = false;
        }
        if room == 0 && wanted > 0 { Err(Error::WouldBlock) } else { Ok(room) }
    }

    fn send(&mut self, sh: &mut Shared, data: &[u8]) -> Result<usize, Error> {
        let room = self.reserve_send(sh, data.len())?;
        self.tx.push(&data[..room]);
        self.pump(sh);
        Ok(room)
    }

    /// Whether there is something to read, or why not.
    fn check_receive(&self) -> Result<bool, Error> {
        if !self.rx.is_empty() {
            Ok(true)
        } else if self.recv_fin || self.read_closed {
            Ok(false)
        } else if self.state == TcpState::Closed {
            Err(self.error.unwrap_or(Error::Closed))
        } else {
            Err(Error::WouldBlock)
        }
    }

    /// Removes what was read.
    fn consume(&mut self, sh: &mut Shared, n: usize) {
        self.rx.consume(&mut sh.mem, n);
        if self.state == TcpState::Closed {
            return;
        }
        self.consumed += n;
        if self.consumed >= self.receive_limit / 2 {
            // Half of it in less than two round trips: the window may be what
            // keeps the peer from sending more.
            let period = 2 * self.srtt.unwrap_or_default().max(Duration::from_millis(10));
            let larger = (2 * self.receive_limit).min(sh.config.max_receive_buffer);
            if self.growth_at.is_some_and(|at| sh.now.saturating_duration_since(at) <= period)
                && sh.mem.fits(sh.config.memory_limit / 4 + larger)
            {
                self.receive_limit = larger;
            }
            self.growth_at = Some(sh.now);
            self.consumed = 0;
        }
        if self.window_update_due() {
            self.send_ack(sh);
        }
    }

    fn shutdown_write(&mut self, sh: &mut Shared) {
        if self.write_closed || self.state == TcpState::Closed {
            return;
        }
        self.write_closed = true;
        (self.write_blocked, self.write_signal, self.memory_waiting) = (false, false, false);
        match self.state {
            TcpState::Established => self.state = TcpState::FinWait1,
            TcpState::CloseWait => self.state = TcpState::LastAck,
            _ => {}
        }
        self.watch_teardown(sh);
        self.pump(sh);
    }

    fn shutdown_read(&mut self, sh: &mut Shared) {
        if self.read_closed {
            return;
        }
        self.read_closed = true;
        // Only what is in the list still matters.
        self.rx.clear(&mut sh.mem);
        self.watch_teardown(sh);
        // A peer that has filled the window can go on.
        if self.window_update_due() {
            self.send_ack(sh);
        }
    }

    /// What the application calls when it is done with the connection.
    pub fn close(&mut self, sh: &mut Shared) {
        if self.handshaking() || !self.rx.is_empty() && self.state != TcpState::Closed {
            // The peer has to know that not everything was read.
            return self.abort(sh);
        }
        self.released = true;
        self.rx.clear(&mut sh.mem);
        self.shutdown_read(sh);
        self.shutdown_write(sh);
    }

    pub fn abort(&mut self, sh: &mut Shared) {
        self.released = true;
        if !matches!(self.state, TcpState::Closed | TcpState::SynSent) {
            self.send_reset(sh);
        }
        self.finish(sh, None);
        self.rx.clear(&mut sh.mem);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn charges_cover_the_memory() {
        assert!(size_of::<SendSegment>() <= 64, "{}", size_of::<SendSegment>());
        assert!(size_of::<SendSegment>() <= SEGMENT_CHARGE, "{}", size_of::<SendSegment>());
        // The largest controller, the detector, and entries of tables.
        let conn = size_of::<Conn>() + 640 + 256 + 128;
        assert!(conn <= CONNECTION_CHARGE, "{conn}");
    }
}
