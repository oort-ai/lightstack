//! Parsing and building of packets.

mod checksum;
mod ip;
pub(crate) mod tcp;

pub(crate) use checksum::partial_checksum;
pub use checksum::{checksum, transport_checksum};
pub use ip::{Fragment, IpPacket};
pub(crate) use ip::{fill_ip_header, ip_header_len, parse_quoted};
pub use tcp::{SackBlock, TcpFlags, TcpOptions, TcpSegment};

pub(crate) const ICMP: u8 = 1;
pub(crate) const TCP: u8 = 6;
pub(crate) const UDP: u8 = 17;
pub(crate) const IPV6_FRAGMENT: u8 = 44;
pub(crate) const ICMPV6: u8 = 58;

pub(crate) fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

pub(crate) fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

pub(crate) fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

pub(crate) fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}
