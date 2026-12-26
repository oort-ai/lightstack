use std::net::IpAddr;
use std::time::Instant;

use crate::error::Error;
use crate::stack::Stack;
use crate::wire::{
    ICMP, ICMPV6, IpPacket, TCP, UDP, be16, be32, checksum, fill_ip_header, ip_header_len, parse_quoted,
    put16, transport_checksum,
};

const PING_CHARGE: usize = 128;
const MAX_PINGS: usize = 256;

/// A ping to an address that is not the stack's.
///
/// It can be answered with [`Stack::reply_ping`], or be dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ping {
    src: IpAddr,
    dst: IpAddr,
    /// The ICMP message.
    message: Vec<u8>,
}

impl Ping {
    /// Who has sent it.
    pub fn src(&self) -> IpAddr {
        self.src
    }

    /// Who is asked.
    pub fn dst(&self) -> IpAddr {
        self.dst
    }

    /// The identifier.
    pub fn ident(&self) -> u16 {
        be16(&self.message, 4)
    }

    /// The sequence number.
    pub fn sequence(&self) -> u16 {
        be16(&self.message, 6)
    }

    /// The data to send back.
    pub fn payload(&self) -> &[u8] {
        &self.message[8..]
    }
}

/// What to answer to a [`Ping`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PingReply {
    /// The host is there.
    Echo,
    /// There is no way to the host.
    Unreachable,
}

/// The size to try if a router does not say it, RFC 1191, section 7.1.
fn plateau(size: usize) -> usize {
    [32_000, 17_914, 8166, 4352, 2002, 1492, 1006, 508, 296].into_iter().find(|&mtu| mtu < size).unwrap_or(68)
}

fn is_error(protocol: u8, message: &[u8]) -> bool {
    match message.first() {
        Some(kind) if protocol == ICMP => matches!(kind, 3 | 11 | 12),
        Some(kind) => protocol == ICMPV6 && *kind < 128,
        None => false,
    }
}

/// ICMP. Pings are answered, unless
/// [`Config::forward_ping`](crate::Config::forward_ping) is set.
impl Stack {
    pub(crate) fn handle_icmp(&mut self, p: &IpPacket<'_>) -> Result<(), Error> {
        let b = p.payload;
        let echo = if p.protocol == ICMP { 8 } else { 128 };
        if b[0] != echo || b[1] != 0 {
            if is_error(p.protocol, b) {
                self.handle_icmp_error(p.protocol, b);
            }
            return Ok(());
        }
        if !self.sh.icmp.take(self.sh.now) {
            return Err(Error::Limit);
        }
        if !self.sh.config.forward_ping || self.is_local(p.dst) {
            return match self.send_echo(p.src, p.dst, b) {
                Err(Error::WouldBlock) => Err(Error::Limit),
                result => result,
            };
        }
        if self.pings.len() >= MAX_PINGS || !self.sh.mem.reserve(b.len() + PING_CHARGE) {
            return Err(Error::Limit);
        }
        self.pings.push_back(Ping { src: p.src, dst: p.dst, message: b.to_vec() });
        Ok(())
    }

    /// The next ping to another address, with
    /// [`Config::forward_ping`](crate::Config::forward_ping).
    pub fn poll_ping(&mut self) -> Option<Ping> {
        let ping = self.pings.pop_front()?;
        self.sh.mem.release(ping.message.len() + PING_CHARGE);
        self.wake();
        Some(ping)
    }

    /// Answers a ping.
    pub fn reply_ping(&mut self, now: Instant, ping: &Ping, reply: PingReply) -> Result<(), Error> {
        self.tick(now);
        let result = match reply {
            PingReply::Echo => self.send_echo(ping.src, ping.dst, &ping.message),
            PingReply::Unreachable => {
                let protocol = if ping.src.is_ipv4() { ICMP } else { ICMPV6 };
                self.send_unreachable(ping.src, ping.dst, protocol, &ping.message, false);
                Ok(())
            }
        };
        self.wake();
        result
    }

    fn send_echo(&mut self, to: IpAddr, from: IpAddr, request: &[u8]) -> Result<(), Error> {
        let (protocol, kind) = if to.is_ipv4() { (ICMP, 0) } else { (ICMPV6, 129) };
        self.send_datagram(from, to, protocol, request.len(), |b| {
            b.copy_from_slice(request);
            b[0] = kind;
            fill_checksum(b, from, to, protocol);
        })
    }

    /// Says that nobody listens on a UDP port.
    pub(crate) fn send_port_unreachable(&mut self, p: &IpPacket<'_>) {
        let code = if p.src.is_ipv4() { 3 } else { 4 };
        self.send_icmp_error(p.src, p.dst, code, p.data);
    }

    /// Says that something cannot be reached, about a packet of which only the parts
    /// that matter are left.
    pub(crate) fn send_unreachable(&mut self, to: IpAddr, dst: IpAddr, protocol: u8, b: &[u8], port: bool) {
        let Ok(header) = ip_header_len(to, dst, b.len()) else { return };
        let mut packet = vec![0; header + b.len()];
        packet[header..].copy_from_slice(b);
        fill_ip_header(&mut packet, to, dst, protocol, 0);
        // Host, and address, unreachable.
        let code = match (to.is_ipv4(), port) {
            (true, true) => 3,
            (true, false) => 1,
            (false, true) => 4,
            (false, false) => 3,
        };
        self.send_icmp_error(to, dst, code, &packet);
    }

    /// Sends a "destination unreachable" about a packet that came from `to`.
    fn send_icmp_error(&mut self, to: IpAddr, from: IpAddr, code: u8, packet: &[u8]) {
        if !self.sh.icmp.take(self.sh.now) {
            return;
        }
        // RFC 1812 and RFC 4443: as much as fits into the smallest MTU.
        let (protocol, kind, limit) = if to.is_ipv4() { (ICMP, 3, 548) } else { (ICMPV6, 1, 1232) };
        let quote = &packet[..packet.len().min(limit)];
        let Ok(mut out) = self.sh.packet(from, to, protocol, 8 + quote.len()) else { return };
        let b = out.transport();
        b[..8].fill(0);
        (b[0], b[1]) = (kind, code);
        b[8..].copy_from_slice(quote);
        fill_checksum(b, from, to, protocol);
        let _ = self.sh.send(out);
    }

    fn handle_icmp_error(&mut self, protocol: u8, b: &[u8]) {
        let Some(q) = parse_quoted(&b[8..]) else { return };
        let too_big = if protocol == ICMP { b[0] == 3 && b[1] == 4 } else { b[0] == 2 };
        match q.protocol {
            TCP => {
                let flow = crate::tcp::FlowKey { local: q.local, remote: q.remote };
                let Some(key) = self.flow(&flow) else { return };
                let c = self.conns.get_mut(key).expect("a flow has a connection");
                // Others can only guess this.
                if !c.is_in_flight(be32(q.transport, 4)) {
                    return;
                }
                if too_big {
                    let mtu = match protocol {
                        ICMP if be16(b, 6) == 0 => plateau(be16(b, 10).into()),
                        ICMP => be16(b, 6).into(),
                        _ => be32(b, 4) as usize,
                    };
                    c.limit_path(&mut self.sh, mtu);
                } else if c.state == crate::TcpState::SynSent {
                    // Later, this can be a problem that will pass.
                    c.finish(&mut self.sh, Some(Error::Unreachable));
                }
                self.settle(key);
            }
            UDP if too_big => self.udp_error(q.local, q.remote, Error::TooLarge),
            UDP => {
                let port = if protocol == ICMP { (3, 3) } else { (1, 4) };
                let error = if (b[0], b[1]) == port { Error::Refused } else { Error::Unreachable };
                self.udp_error(q.local, q.remote, error);
            }
            _ => {}
        }
    }
}

fn fill_checksum(b: &mut [u8], src: IpAddr, dst: IpAddr, protocol: u8) {
    put16(b, 2, 0);
    let sum = if protocol == ICMP { checksum(b) } else { transport_checksum(src, dst, protocol, b) };
    put16(b, 2, sum);
}
