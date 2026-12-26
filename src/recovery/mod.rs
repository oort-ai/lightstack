//! How connections find out what got lost.
//!
//! A [`Detector`] belongs to one connection. The connection keeps the segments,
//! measures the time and sends; a detector only looks at what is in flight.

mod classic;
mod rack;

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::SackBlock;
use crate::tcp::SendSegment;

/// A segment that was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    /// Its sequence numbers.
    pub range: SackBlock,
    /// When it was sent the last time.
    pub sent: Instant,
    /// How often it was sent.
    pub transmissions: u32,
    /// The next sequence number when it was sent again.
    pub retransmit_end: u32,
    /// Whether the peer has it.
    pub sacked: bool,
    /// Whether it was found to be lost, and not sent again yet.
    pub lost: bool,
    /// Whether it will be sent again for another reason.
    pub repair: bool,
    /// Whether it has data, and not only a SYN or FIN.
    pub data: bool,
    /// Whether it was sent again since it was too large for the path. An
    /// acknowledgement can then be for either one.
    pub pmtu_repair: bool,
}

/// The segments in flight, in the order of their sequence numbers.
#[derive(Clone, Copy)]
pub struct Flight<'a>(Inner<'a>);

#[derive(Clone, Copy)]
enum Inner<'a> {
    /// With the number of those that are sacked, and the stack's epoch.
    Connection(&'a VecDeque<SendSegment>, usize, Instant),
    Slice(&'a [Segment]),
}

impl<'a> Flight<'a> {
    pub(crate) fn of(segments: &'a VecDeque<SendSegment>, sacked: usize, epoch: Instant) -> Self {
        Flight(Inner::Connection(segments, sacked, epoch))
    }

    /// The number of segments.
    pub fn len(&self) -> usize {
        match self.0 {
            Inner::Connection(s, _, _) => s.len(),
            Inner::Slice(s) => s.len(),
        }
    }

    /// How many of them the peer has. Unlike a look at each, this costs nothing.
    pub fn sacked(&self) -> usize {
        match self.0 {
            Inner::Connection(_, sacked, _) => sacked,
            Inner::Slice(s) => s.iter().filter(|s| s.sacked).count(),
        }
    }

    /// Whether nothing is in flight.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// One of the segments.
    ///
    /// # Panics
    ///
    /// If there are fewer.
    pub fn get(&self, index: usize) -> Segment {
        match self.0 {
            Inner::Connection(s, _, epoch) => s[index].describe(epoch),
            Inner::Slice(s) => s[index],
        }
    }

    /// All segments.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = Segment> + 'a {
        let flight = *self;
        (0..self.len()).map(move |i| flight.get(i))
    }
}

/// For tests of a detector.
impl<'a> From<&'a [Segment]> for Flight<'a> {
    fn from(segments: &'a [Segment]) -> Self {
        Flight(Inner::Slice(segments))
    }
}

/// Why a [`Detector`] is asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// An acknowledgement arrived.
    Ack,
    /// The time came that the detector has asked for.
    Timer,
    /// The peer did not answer for the retransmission timeout.
    Timeout,
    /// The peer has discarded what it had acknowledged selectively.
    Reneging,
    /// Something was sent.
    Transmit,
}

/// The state of the connection when a [`Detector`] is asked.
#[derive(Clone, Copy, Debug)]
pub struct Event {
    /// Why.
    pub cause: Cause,
    /// When.
    pub now: Instant,
    /// The first sequence number that was not acknowledged.
    pub una: u32,
    /// The next one to be sent.
    pub next: u32,
    /// The most data in a segment.
    pub mss: u32,
    /// By how much the cumulative acknowledgement advanced.
    pub acked: u64,
    /// If this is a duplicate acknowledgement, how many there were in a row.
    pub duplicates: u32,
    /// The smoothed round trip time.
    pub srtt: Option<Duration>,
    /// When the retransmission timeout ends.
    pub rto_at: Option<Instant>,
    /// Whether the peer supports selective acknowledgements.
    pub sack: bool,
    /// Whether this one has some.
    pub has_sack: bool,
    /// Data that the peer has received again.
    pub dsack: Option<SackBlock>,
    /// Whether the connection recovers from a loss.
    pub in_recovery: bool,
    /// Whether this ends the recovery.
    pub recovery_done: bool,
    /// Whether it may send something to provoke an acknowledgement.
    pub can_probe: bool,
}

/// What a [`Detector`] has found.
#[derive(Clone, Debug, Default)]
pub struct Decision {
    /// The segments that are lost, at most [`Self::MAX_LOST`].
    pub lost: Vec<SackBlock>,
    /// Whether there are more, for which it has to be asked again.
    pub more: bool,
    /// When to ask again.
    pub next: Option<Instant>,
    /// Whether to send the last segment again, or a new one.
    pub probe: bool,
    /// How much a probe has repaired, before it was found to be lost.
    pub repaired: Option<u32>,
}

impl Decision {
    /// The most segments in one decision, so that its size is bounded.
    pub const MAX_LOST: usize = 64;

    /// Adds a lost segment.
    pub fn lose(&mut self, segment: &Segment) {
        if self.lost.len() == Self::MAX_LOST {
            self.more = true;
        } else {
            self.lost.push(segment.range);
        }
    }
}

/// Finds out what got lost.
pub trait Detector: Send {
    /// A segment was sent. `next` is the sequence number after all that was sent,
    /// and `probe` is set for what the detector has asked for.
    fn on_sent(&mut self, _segment: &Segment, _next: u32, _probe: bool) {}
    /// The peer has got a segment. This is called once for each.
    fn on_delivered(&mut self, _segment: &Segment, _now: Instant) {}
    /// Decides what is lost.
    fn evaluate(&mut self, event: &Event, flight: Flight<'_>) -> Decision;
}

/// Makes a [`Detector`] for a new connection.
pub type DetectorFactory = Arc<dyn Fn() -> Box<dyn Detector> + Send + Sync>;

/// Which [`Detector`] connections use.
#[derive(Clone, Default)]
#[non_exhaustive]
pub enum LossRecovery {
    /// Counts duplicate and selective acknowledgements.
    #[default]
    Classic,
    /// Compares times, and probes for losses at the end of the data: RACK-TLP, RFC
    /// 8985. Peers without selective acknowledgements get [`Classic`](Self::Classic).
    RackTlp,
    /// One from elsewhere.
    Custom(DetectorFactory),
}

impl LossRecovery {
    /// A detector for a new connection.
    pub fn build(&self) -> Box<dyn Detector> {
        match self {
            LossRecovery::Classic => Box::new(classic::Classic),
            LossRecovery::RackTlp => Box::new(rack::Rack::new()),
            LossRecovery::Custom(factory) => factory(),
        }
    }
}

impl fmt::Debug for LossRecovery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LossRecovery::Classic => "Classic",
            LossRecovery::RackTlp => "RackTlp",
            LossRecovery::Custom(_) => "Custom",
        })
    }
}

#[cfg(test)]
mod testing {
    use super::*;

    pub fn segment(seq: u32, sent: Instant) -> Segment {
        Segment {
            range: SackBlock { start: seq, end: seq.wrapping_add(1000) },
            sent,
            transmissions: 1,
            retransmit_end: 0,
            sacked: false,
            lost: false,
            repair: false,
            data: true,
            pmtu_repair: false,
        }
    }

    pub fn event(cause: Cause, now: Instant, una: u32, next: u32) -> Event {
        Event {
            cause,
            now,
            una,
            next,
            mss: 1000,
            acked: 0,
            duplicates: 0,
            srtt: Some(Duration::from_millis(10)),
            rto_at: None,
            sack: true,
            has_sack: false,
            dsack: None,
            in_recovery: false,
            recovery_done: false,
            can_probe: false,
        }
    }
}
