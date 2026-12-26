use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::{ICMP, ICMPV6, IPV6_FRAGMENT, TCP, UDP, be16, be32, checksum, put16, transport_checksum};
use crate::Error;

/// Where a fragment belongs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fragment {
    /// The datagram's identification.
    pub id: u32,
    /// The offset of the payload in the datagram's payload.
    pub offset: usize,
    /// Whether this is not the last one.
    pub more: bool,
}

/// An IP packet, borrowed from the bytes that it was parsed from.
#[derive(Clone, Copy, Debug)]
pub struct IpPacket<'a> {
    /// The source address.
    pub src: IpAddr,
    /// The destination address.
    pub dst: IpAddr,
    /// The transport protocol, after all IPv6 extension headers.
    pub protocol: u8,
    /// TTL or hop limit.
    pub hop_limit: u8,
    /// Set if this is a fragment.
    pub fragment: Option<Fragment>,
    /// The packet without anything that followed it.
    pub data: &'a [u8],
    /// What the packet carries.
    pub payload: &'a [u8],
}

impl<'a> IpPacket<'a> {
    /// Parses a packet. The IPv4 header checksum is verified, the payload is not.
    pub fn parse(b: &'a [u8]) -> Result<Self, Error> {
        match b.first().map(|v| v >> 4) {
            Some(4) => Self::parse_v4(b),
            Some(6) => Self::parse_v6(b),
            _ => Err(Error::Malformed),
        }
    }

    fn parse_v4(b: &'a [u8]) -> Result<Self, Error> {
        if b.len() < 20 {
            return Err(Error::Malformed);
        }
        let (header, total) = (usize::from(b[0] & 15) * 4, usize::from(be16(b, 2)));
        if header < 20 || total < header || total > b.len() || b[6] & 0x80 != 0 {
            return Err(Error::Malformed);
        }
        if checksum(&b[..header]) != 0 {
            return Err(Error::Checksum);
        }
        validate_options(&b[20..header], false)?;
        let payload = &b[header..total];
        let field = be16(b, 6);
        let (offset, more) = (usize::from(field & 0x1fff) * 8, field & 0x2000 != 0);
        let fragment = (more || offset != 0).then(|| Fragment { id: u32::from(be16(b, 4)), offset, more });
        if fragment.is_some()
            && (payload.is_empty()
                || more && !payload.len().is_multiple_of(8)
                || field & 0x4000 != 0
                || offset + payload.len() > 65_515)
        {
            return Err(Error::Malformed);
        }
        Ok(IpPacket {
            src: Ipv4Addr::from(be32(b, 12)).into(),
            dst: Ipv4Addr::from(be32(b, 16)).into(),
            protocol: b[9],
            hop_limit: b[8],
            fragment,
            data: &b[..total],
            payload,
        })
    }

    fn parse_v6(b: &'a [u8]) -> Result<Self, Error> {
        if b.len() < 40 {
            return Err(Error::Malformed);
        }
        let total = 40 + usize::from(be16(b, 4));
        if total > b.len() {
            return Err(Error::Malformed);
        }
        let b = &b[..total];
        let mut packet = IpPacket {
            src: v6(b, 8),
            dst: v6(b, 24),
            protocol: 0,
            hop_limit: b[7],
            fragment: None,
            data: b,
            payload: &[],
        };
        let (mut next, mut at) = (b[6], 40);
        for _ in 0..=8 {
            match next {
                0 | 43 | 60 => {
                    if at + 2 > total || next == 0 && at != 40 {
                        return Err(Error::Malformed);
                    }
                    let len = (usize::from(b[at + 1]) + 1) * 8;
                    if at + len > total {
                        return Err(Error::Malformed);
                    }
                    if next == 43 {
                        // A routing header with segments left is for routers.
                        if b[at + 3] != 0 {
                            return Err(Error::Unsupported);
                        }
                    } else {
                        validate_options(&b[at + 2..at + len], true)?;
                    }
                    next = b[at];
                    at += len;
                }
                IPV6_FRAGMENT => {
                    if at + 8 > total || b[at + 1] != 0 {
                        return Err(Error::Malformed);
                    }
                    let field = be16(b, at + 2);
                    let (offset, more) = (usize::from(field & 0xfff8), field & 1 != 0);
                    packet.protocol = b[at];
                    packet.payload = &b[at + 8..];
                    packet.fragment = Some(Fragment { id: be32(b, at + 4), offset, more });
                    if field & 6 != 0
                        || packet.payload.is_empty()
                        || more && !packet.payload.len().is_multiple_of(8)
                        || offset + packet.payload.len() > 65_535
                    {
                        return Err(Error::Malformed);
                    }
                    return Ok(packet);
                }
                // IPsec ends elsewhere.
                50 | 51 => return Err(Error::Unsupported),
                _ => {
                    packet.protocol = next;
                    packet.payload = &b[at..];
                    return Ok(packet);
                }
            }
        }
        Err(Error::Malformed)
    }

    /// Checks the header of the transport protocol and, if `verify` is set, its checksum.
    pub(crate) fn validate_transport(&self, verify: bool) -> Result<(), Error> {
        let b = self.payload;
        if self.fragment.is_some() {
            return Err(Error::Malformed);
        }
        match self.protocol {
            TCP => {
                let header = b.get(12).map_or(0, |v| usize::from(v >> 4) * 4);
                if header < 20 || header > b.len() {
                    return Err(Error::Malformed);
                }
            }
            UDP => {
                if b.len() < 8 || usize::from(be16(b, 4)) != b.len() {
                    return Err(Error::Malformed);
                }
                if verify && be16(b, 6) == 0 {
                    return if self.src.is_ipv4() { Ok(()) } else { Err(Error::Checksum) };
                }
            }
            ICMP => {
                if !self.src.is_ipv4() || b.len() < 8 {
                    return Err(Error::Malformed);
                }
                return if checksum(b) == 0 { Ok(()) } else { Err(Error::Checksum) };
            }
            ICMPV6 => {
                if !self.src.is_ipv6() || b.len() < 8 {
                    return Err(Error::Malformed);
                }
            }
            _ => return Err(Error::Unsupported),
        }
        if (verify || self.protocol == ICMPV6)
            && transport_checksum(self.src, self.dst, self.protocol, b) != 0
        {
            return Err(Error::Checksum);
        }
        Ok(())
    }
}

fn v6(b: &[u8], at: usize) -> IpAddr {
    let octets: [u8; 16] = b[at..at + 16].try_into().expect("16 bytes");
    Ipv6Addr::from(octets).into()
}

fn validate_options(mut b: &[u8], v6: bool) -> Result<(), Error> {
    while let Some(&kind) = b.first() {
        // One is the end of the list, the other is padding.
        if kind == 0 && !v6 {
            return Ok(());
        }
        if kind == u8::from(!v6) {
            b = &b[1..];
            continue;
        }
        let len = usize::from(*b.get(1).ok_or(Error::Malformed)?) + if v6 { 2 } else { 0 };
        if len < 2 || len > b.len() {
            return Err(Error::Malformed);
        }
        // Options that must not be skipped if unknown, and source routes.
        if v6 && kind & 0xc0 != 0 || !v6 && matches!(kind, 131 | 137) {
            return Err(Error::Unsupported);
        }
        b = &b[len..];
    }
    Ok(())
}

/// The length of the header for a packet between two addresses of the same family.
pub(crate) fn ip_header_len(src: IpAddr, dst: IpAddr, payload: usize) -> Result<usize, Error> {
    let (header, limit) = match (src, dst) {
        (IpAddr::V4(_), IpAddr::V4(_)) => (20, 65_515),
        (IpAddr::V6(_), IpAddr::V6(_)) => (40, 65_535),
        _ => return Err(Error::Malformed),
    };
    if payload > limit { Err(Error::TooLarge) } else { Ok(header) }
}

/// Fills in the header of the packet `b`, which has its final length.
pub(crate) fn fill_ip_header(b: &mut [u8], src: IpAddr, dst: IpAddr, protocol: u8, id: u16) {
    let len = b.len();
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            b[..20].fill(0);
            b[0] = 0x45;
            put16(b, 2, len as u16);
            put16(b, 4, id);
            b[6] = 0x40;
            b[8] = 64;
            b[9] = protocol;
            b[12..16].copy_from_slice(&src.octets());
            b[16..20].copy_from_slice(&dst.octets());
            let sum = checksum(&b[..20]);
            put16(b, 10, sum);
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            b[..40].fill(0);
            b[0] = 0x60;
            put16(b, 4, (len - 40) as u16);
            b[6] = protocol;
            b[7] = 64;
            b[8..24].copy_from_slice(&src.octets());
            b[24..40].copy_from_slice(&dst.octets());
        }
        _ => unreachable!("`ip_header_len` has checked the families"),
    }
}

/// What an ICMP error says about the packet that caused it.
pub(crate) struct Quoted<'a> {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub protocol: u8,
    /// At least 8 bytes.
    pub transport: &'a [u8],
}

/// Parses the packet in an ICMP error. It is cut off, so its lengths do not count.
pub(crate) fn parse_quoted(b: &[u8]) -> Option<Quoted<'_>> {
    if b.len() < 20 {
        return None;
    }
    let (src, dst, protocol, at): (IpAddr, IpAddr, u8, usize) = match b[0] >> 4 {
        4 => {
            let header = usize::from(b[0] & 15) * 4;
            if header < 20 || be16(b, 6) & 0x1fff != 0 {
                return None;
            }
            (Ipv4Addr::from(be32(b, 12)).into(), Ipv4Addr::from(be32(b, 16)).into(), b[9], header)
        }
        6 => {
            if b.len() < 48 {
                return None;
            }
            let (mut next, mut at) = (b[6], 40);
            for _ in 0..8 {
                match next {
                    0 | 43 | 60 => {
                        let len = (usize::from(*b.get(at + 1)?) + 1) * 8;
                        next = b[at];
                        at += len;
                    }
                    IPV6_FRAGMENT => {
                        if b.len() < at + 8 || be16(b, at + 2) & 0xfff8 != 0 {
                            return None;
                        }
                        next = b[at];
                        at += 8;
                    }
                    _ => break,
                }
            }
            (v6(b, 8), v6(b, 24), next, at)
        }
        _ => return None,
    };
    let transport = b.get(at..).filter(|t| t.len() >= 8)?;
    Some(Quoted {
        local: SocketAddr::new(src, be16(transport, 0)),
        remote: SocketAddr::new(dst, be16(transport, 2)),
        protocol,
        transport,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(src: &str, dst: &str, protocol: u8, payload: &[u8]) -> Vec<u8> {
        let (src, dst) = (src.parse().unwrap(), dst.parse().unwrap());
        let header = ip_header_len(src, dst, payload.len()).unwrap();
        let mut b = vec![0; header + payload.len()];
        b[header..].copy_from_slice(payload);
        fill_ip_header(&mut b, src, dst, protocol, 7);
        b
    }

    #[test]
    fn round_trips() {
        for (src, dst) in [("192.0.2.1", "192.0.2.2"), ("2001:db8::1", "2001:db8::2")] {
            let mut b = packet(src, dst, 17, b"payload");
            // Padding of the link is not part of the packet.
            b.extend([0; 9]);
            let p = IpPacket::parse(&b).unwrap();
            assert_eq!((p.src, p.dst), (src.parse().unwrap(), dst.parse().unwrap()));
            assert_eq!((p.protocol, p.hop_limit, p.payload), (17, 64, &b"payload"[..]));
            assert_eq!(p.data.len(), b.len() - 9);
            assert!(p.fragment.is_none());
        }
    }

    #[test]
    fn rejects_malformed_packets() {
        let good = packet("192.0.2.1", "192.0.2.2", 17, &[0; 16]);
        let with = |at: usize, v: u8| {
            let mut b = good.clone();
            b[at] = v;
            b[10..12].fill(0);
            let header = usize::from(b[0] & 15) * 4;
            let sum = checksum(&b[..header.min(b.len())]);
            put16(&mut b, 10, sum);
            IpPacket::parse(&b).map(|_| ())
        };
        assert_eq!(IpPacket::parse(&[]).unwrap_err(), Error::Malformed);
        assert_eq!(IpPacket::parse(&good[..19]).unwrap_err(), Error::Malformed);
        assert_eq!(IpPacket::parse(&good[..30]).unwrap_err(), Error::Malformed);
        assert_eq!(with(0, 0x44), Err(Error::Malformed));
        assert_eq!(with(0, 0x55), Err(Error::Malformed));
        assert_eq!(with(3, 10), Err(Error::Malformed));
        assert_eq!(with(6, 0x80), Err(Error::Malformed));
        assert_eq!(with(8, 1), Ok(()));
        let mut bad = good.clone();
        bad[15] ^= 1;
        assert_eq!(IpPacket::parse(&bad).unwrap_err(), Error::Checksum);
    }

    #[test]
    fn walks_ipv6_extension_headers() {
        // Hop-by-hop with padding, then destination options, then UDP.
        let mut payload = vec![60, 0, 1, 4, 0, 0, 0, 0, 17, 0, 1, 4, 0, 0, 0, 0];
        payload.extend(b"transport");
        let b = packet("2001:db8::1", "2001:db8::2", 0, &payload);
        let p = IpPacket::parse(&b).unwrap();
        assert_eq!((p.protocol, p.payload), (17, &b"transport"[..]));

        // Hop-by-hop is only allowed in front, and unknown options may demand a drop.
        payload[0] = 0;
        let b = packet("2001:db8::1", "2001:db8::2", 0, &payload);
        assert_eq!(IpPacket::parse(&b).unwrap_err(), Error::Malformed);
        payload[0] = 60;
        payload[2] = 0xc1;
        let b = packet("2001:db8::1", "2001:db8::2", 0, &payload);
        assert_eq!(IpPacket::parse(&b).unwrap_err(), Error::Unsupported);

        // The chain is bounded.
        let chain: Vec<u8> = [60, 0, 1, 4, 0, 0, 0, 0].repeat(20);
        let b = packet("2001:db8::1", "2001:db8::2", 60, &chain);
        assert_eq!(IpPacket::parse(&b).unwrap_err(), Error::Malformed);
    }

    #[test]
    fn quoted_packets_may_be_cut_off() {
        let mut udp = vec![0; 100];
        udp[..4].copy_from_slice(&[0, 80, 1, 0]);
        for (src, dst, header) in [("192.0.2.1", "192.0.2.2", 20), ("2001:db8::1", "2001:db8::2", 40)] {
            let b = packet(src, dst, 17, &udp);
            let q = parse_quoted(&b[..header + 8]).unwrap();
            assert_eq!((q.local.port(), q.remote.port(), q.protocol), (80, 256, 17));
            assert!(parse_quoted(&b[..header + 7]).is_none());
        }
    }
}
