//! The Internet checksum, RFC 1071.

use std::net::IpAddr;

/// The ones' complement sum of `data` as native-endian words, not yet folded.
///
/// The sum does not depend on the byte order, except that the result has the same
/// one. Adding 32-bit words to a 64-bit sum needs no carries for any packet, and
/// compilers turn it into vector instructions.
fn sum(data: &[u8]) -> u64 {
    let mut lanes = [0u64; 8];
    let (blocks, rest) = data.as_chunks::<32>();
    for block in blocks {
        for (lane, word) in lanes.iter_mut().zip(block.as_chunks().0) {
            *lane += u64::from(u32::from_ne_bytes(*word));
        }
    }
    let mut total: u64 = lanes.iter().sum();
    let (pairs, rest) = rest.as_chunks();
    for pair in pairs {
        total += u64::from(u16::from_ne_bytes(*pair));
    }
    if let [last] = rest {
        total += u64::from(u16::from_ne_bytes([*last, 0]));
    }
    total
}

fn fold(mut sum: u64) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (sum as u16).to_be()
}

/// The Internet checksum of `data`. It is 0 if `data` contains its own valid checksum.
pub fn checksum(data: &[u8]) -> u16 {
    !fold(sum(data))
}

fn pseudo_header(src: IpAddr, dst: IpAddr, protocol: u8, len: usize) -> u64 {
    let addresses = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => sum(&s.octets()) + sum(&d.octets()),
        (IpAddr::V6(s), IpAddr::V6(d)) => sum(&s.octets()) + sum(&d.octets()),
        _ => 0,
    };
    addresses
        + u64::from(u16::from(protocol).to_be())
        + u64::from(((len >> 16) as u16).to_be())
        + u64::from((len as u16).to_be())
}

/// The checksum of a transport `segment`, including the pseudo-header.
pub fn transport_checksum(src: IpAddr, dst: IpAddr, protocol: u8, segment: &[u8]) -> u16 {
    !fold(pseudo_header(src, dst, protocol, segment.len()) + sum(segment))
}

/// What a device that completes checksums expects in the checksum field: the sum
/// of the pseudo-header, not complemented.
pub(crate) fn partial_checksum(src: IpAddr, dst: IpAddr, protocol: u8, len: usize) -> u16 {
    fold(pseudo_header(src, dst, protocol, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        for pair in data.chunks(2) {
            sum += u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0));
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn matches_the_reference_for_every_length() {
        let data: Vec<u8> = (0..70_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        for len in (0..300).chain([1459, 1460, 9000, 14_999, 65_535, 70_000]) {
            assert_eq!(checksum(&data[..len]), reference(&data[..len]), "length {len}");
            let start = len % 7;
            assert_eq!(checksum(&data[start..len.max(start)]), reference(&data[start..len.max(start)]));
        }
        assert_eq!(checksum(&[0xff; 65_536]), 0);
    }

    #[test]
    fn known_vectors() {
        // RFC 1071, section 3.
        assert_eq!(checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]), !0xddf2);
        let header =
            [0x45, 0, 0, 0x73, 0, 0, 0x40, 0, 0x40, 0x11, 0, 0, 0xc0, 0xa8, 0, 1, 0xc0, 0xa8, 0, 0xc7];
        assert_eq!(checksum(&header), 0xb861);
    }

    #[test]
    fn pseudo_header_is_included() {
        for (src, dst) in [("192.0.2.1", "192.0.2.2"), ("2001:db8::1", "2001:db8::2")] {
            let (src, dst): (IpAddr, IpAddr) = (src.parse().unwrap(), dst.parse().unwrap());
            let mut manual = Vec::new();
            match (src, dst) {
                (IpAddr::V4(s), IpAddr::V4(d)) => {
                    manual.extend(s.octets().into_iter().chain(d.octets()));
                    manual.extend([0, 6, 0, 5]);
                }
                (IpAddr::V6(s), IpAddr::V6(d)) => {
                    manual.extend(s.octets().into_iter().chain(d.octets()));
                    manual.extend([0, 0, 0, 5, 0, 0, 0, 6]);
                }
                _ => unreachable!(),
            }
            assert_eq!(partial_checksum(src, dst, 6, 5), !checksum(&manual));
            manual.extend(b"hello");
            assert_eq!(transport_checksum(src, dst, 6, b"hello"), checksum(&manual));
        }
    }
}
