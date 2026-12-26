use std::fmt;
use std::ops::BitOr;

use super::{be16, be32, put32};
use crate::Error;

/// The flags of a TCP segment.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct TcpFlags(pub u8);

impl TcpFlags {
    /// No more data from the sender.
    pub const FIN: Self = Self(1);
    /// Synchronize sequence numbers.
    pub const SYN: Self = Self(2);
    /// Reset the connection.
    pub const RST: Self = Self(4);
    /// Push function.
    pub const PSH: Self = Self(8);
    /// The acknowledgement field is significant.
    pub const ACK: Self = Self(16);

    /// Whether any of the flags in `other` is set.
    pub const fn has(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }
}

impl BitOr for TcpFlags {
    type Output = Self;
    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl fmt::Debug for TcpFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut names = Vec::new();
        for (flag, name) in [
            (Self::FIN, "FIN"),
            (Self::SYN, "SYN"),
            (Self::RST, "RST"),
            (Self::PSH, "PSH"),
            (Self::ACK, "ACK"),
        ] {
            if self.has(flag) {
                names.push(name);
            }
        }
        f.write_str(&names.join("|"))
    }
}

/// A range of sequence numbers, up to and without `end`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SackBlock {
    /// The first sequence number.
    pub start: u32,
    /// The one after the last.
    pub end: u32,
}

/// The options of a TCP segment that matter to the stack.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpOptions {
    /// The maximum segment size.
    pub mss: Option<u16>,
    /// The window scale, at most 14.
    pub window_scale: Option<u8>,
    /// Whether selective acknowledgements are permitted.
    pub sack_permitted: bool,
    /// Value and echo reply of the timestamps option.
    pub timestamps: Option<(u32, u32)>,
    blocks: [SackBlock; 4],
    count: usize,
}

impl TcpOptions {
    /// Parses the options in a TCP header.
    pub fn parse(mut b: &[u8]) -> Result<Self, Error> {
        let mut o = TcpOptions::default();
        while let Some(&kind) = b.first() {
            if kind == 0 {
                break;
            }
            if kind == 1 {
                b = &b[1..];
                continue;
            }
            let len = usize::from(*b.get(1).ok_or(Error::Malformed)?);
            if len < 2 || len > b.len() {
                return Err(Error::Malformed);
            }
            match (kind, len) {
                (2, 4) => match be16(b, 2) {
                    0 => return Err(Error::Malformed),
                    mss => o.mss = Some(mss),
                },
                (3, 3) => o.window_scale = Some(b[2].min(14)),
                (4, 2) => o.sack_permitted = true,
                (5, 10 | 18 | 26 | 34) => {
                    o.count = (len - 2) / 8;
                    for (block, b) in o.blocks.iter_mut().zip(b[2..len].as_chunks::<8>().0) {
                        *block = SackBlock { start: be32(b, 0), end: be32(b, 4) };
                    }
                }
                (8, 10) => o.timestamps = Some((be32(b, 2), be32(b, 6))),
                (2..=5 | 8, _) => return Err(Error::Malformed),
                _ => {}
            }
            b = &b[len..];
        }
        Ok(o)
    }

    /// The blocks of the SACK option.
    pub fn sack_blocks(&self) -> &[SackBlock] {
        &self.blocks[..self.count]
    }

    /// Takes a first block out that reports a duplicate, RFC 2883.
    pub(crate) fn split_dsack(&mut self, ack: u32) -> Option<SackBlock> {
        let blocks = self.sack_blocks();
        let first = *blocks.first()?;
        if !before(first.start, first.end) {
            return None;
        }
        let contained =
            blocks.get(1).is_some_and(|b| !before(first.start, b.start) && !after(first.end, b.end));
        if after(first.end, ack) && !contained {
            return None;
        }
        self.blocks.copy_within(1.., 0);
        self.count -= 1;
        Some(first)
    }
}

/// A TCP segment, borrowed from the payload of an IP packet.
#[derive(Clone, Copy, Debug)]
pub struct TcpSegment<'a> {
    /// The port that it came from.
    pub src_port: u16,
    /// The port that it is for.
    pub dst_port: u16,
    /// The sequence number.
    pub seq: u32,
    /// The acknowledgement number.
    pub ack: u32,
    /// The flags.
    pub flags: TcpFlags,
    /// The window, not scaled.
    pub window: u16,
    /// The options.
    pub options: TcpOptions,
    /// The data.
    pub payload: &'a [u8],
}

impl<'a> TcpSegment<'a> {
    /// Parses a segment, without verifying its checksum.
    pub fn parse(b: &'a [u8]) -> Result<Self, Error> {
        let header = b.get(12).map_or(0, |v| usize::from(v >> 4) * 4);
        if header < 20 || header > b.len() {
            return Err(Error::Malformed);
        }
        Ok(TcpSegment {
            src_port: be16(b, 0),
            dst_port: be16(b, 2),
            seq: be32(b, 4),
            ack: be32(b, 8),
            flags: TcpFlags(b[13]),
            window: be16(b, 14),
            options: TcpOptions::parse(&b[20..header])?,
            payload: &b[header..],
        })
    }

    /// How much of the sequence space it takes.
    pub(crate) fn sequence_len(&self) -> u32 {
        self.payload.len() as u32
            + u32::from(self.flags.has(TcpFlags::SYN))
            + u32::from(self.flags.has(TcpFlags::FIN))
    }
}

/// The options of an outgoing segment, padded to a multiple of 4 bytes.
pub(crate) struct OptionWriter {
    bytes: [u8; 40],
    len: usize,
}

impl OptionWriter {
    pub fn new() -> Self {
        OptionWriter { bytes: [0; 40], len: 0 }
    }

    pub fn put(&mut self, b: &[u8]) {
        self.bytes[self.len..self.len + b.len()].copy_from_slice(b);
        self.len += b.len();
    }

    pub fn timestamps(&mut self, value: u32, echo: u32) {
        self.put(&[1, 1, 8, 10]);
        self.put(&value.to_be_bytes());
        self.put(&echo.to_be_bytes());
    }

    pub fn sack(&mut self, blocks: &[SackBlock]) {
        self.put(&[1, 1, 5, 2 + 8 * blocks.len() as u8]);
        for block in blocks {
            put32(&mut self.bytes, self.len, block.start);
            put32(&mut self.bytes, self.len + 4, block.end);
            self.len += 8;
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        debug_assert_eq!(self.len % 4, 0);
        &self.bytes[..self.len]
    }

    pub fn len(&self) -> usize {
        self.len
    }
}

/// Whether the sequence number `a` comes before `b`.
pub(crate) fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

/// Whether the sequence number `a` comes after `b`.
pub(crate) fn after(a: u32, b: u32) -> bool {
    before(b, a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options() {
        let b = [2, 4, 5, 180, 1, 3, 3, 20, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2, 0, 99];
        let o = TcpOptions::parse(&b).unwrap();
        assert_eq!((o.mss, o.window_scale, o.sack_permitted), (Some(1460), Some(14), true));
        assert_eq!(o.timestamps, Some((1, 2)));

        let o = TcpOptions::parse(&[5, 18, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4]).unwrap();
        assert_eq!(o.sack_blocks(), [SackBlock { start: 1, end: 2 }, SackBlock { start: 3, end: 4 }]);

        // Unknown options are skipped.
        assert!(TcpOptions::parse(&[254, 4, 1, 2, 4, 2]).unwrap().sack_permitted);
        for bad in [
            &[2][..],
            &[2, 1],
            &[2, 4, 0, 0],
            &[2, 3, 1],
            &[3, 4, 1, 1],
            &[5, 9, 0, 0, 0, 0, 0, 0, 0],
            &[8, 11],
        ] {
            assert_eq!(TcpOptions::parse(bad).unwrap_err(), Error::Malformed, "{bad:?}");
        }
    }

    #[test]
    fn dsack_is_split_off() {
        let parse = |blocks: &[(u32, u32)]| {
            let mut w = OptionWriter::new();
            let blocks: Vec<_> = blocks.iter().map(|&(start, end)| SackBlock { start, end }).collect();
            w.sack(&blocks);
            TcpOptions::parse(w.as_slice()).unwrap()
        };
        let mut o = parse(&[(10, 20), (100, 200)]);
        assert_eq!(o.split_dsack(50), Some(SackBlock { start: 10, end: 20 }));
        assert_eq!(o.sack_blocks(), [SackBlock { start: 100, end: 200 }]);
        let mut o = parse(&[(120, 130), (100, 200)]);
        assert_eq!(o.split_dsack(50), Some(SackBlock { start: 120, end: 130 }));
        let mut o = parse(&[(100, 200), (300, 400)]);
        assert_eq!(o.split_dsack(50), None);
        assert_eq!(o.sack_blocks().len(), 2);
    }

    #[test]
    fn sequence_numbers_wrap() {
        assert!(before(0xffff_fff0, 5) && after(5, 0xffff_fff0) && !before(5, 5));
    }
}
