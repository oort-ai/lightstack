use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Instant;

use crate::error::Error;
use crate::shared::Shared;
use crate::stack::{Endpoint, Stack, UdpHandle, normalize};
use crate::util::Key;
use crate::wire::{IpPacket, UDP, be16, put16, transport_checksum};

/// What a socket, and what a datagram, costs besides its data.
const SOCKET_CHARGE: usize = 512;
const DATAGRAM_CHARGE: usize = 128;
const MAX_QUEUED: usize = 64;
const MAX_FORWARDED: usize = 1024;

/// A UDP datagram.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Datagram {
    /// Where it comes from.
    pub src: SocketAddr,
    /// Where it goes.
    pub dst: SocketAddr,
    /// Its contents.
    pub payload: Vec<u8>,
}

impl Datagram {
    fn charge(&self) -> usize {
        self.payload.len() + DATAGRAM_CHARGE
    }
}

pub(crate) struct UdpSocket {
    local: Endpoint,
    remote: Option<SocketAddr>,
    queue: VecDeque<Datagram>,
    bytes: usize,
    error: Option<Error>,
    /// Whether there is an event for it.
    pub listed: bool,
}

/// UDP. There are sockets, and there is a way without them: if
/// [`Config::forward_udp`](crate::Config::forward_udp) is set, datagrams that are for
/// no socket can be polled.
impl Stack {
    pub(crate) fn handle_udp(&mut self, p: &IpPacket<'_>) -> Result<(), Error> {
        let (header, payload) = p.payload.split_at(8);
        let src = SocketAddr::new(p.src, be16(header, 0));
        let dst = SocketAddr::new(p.dst, be16(header, 2));
        if dst.port() == 0 {
            return Err(Error::Malformed);
        }
        let bound = if self.udp_bound.is_empty() {
            None
        } else {
            Endpoint::candidates(dst).iter().find_map(|e| self.udp_bound.get(e)).copied()
        };
        let Some(key) = bound else {
            if !self.sh.config.forward_udp {
                self.send_port_unreachable(p);
                return Ok(());
            }
            if self.datagrams.len() >= MAX_FORWARDED {
                return Err(Error::Limit);
            }
            let datagram = keep(&mut self.sh, src, dst, payload)?;
            self.datagrams.push_back(datagram);
            return Ok(());
        };
        let socket = self.udp.get_mut(key).expect("it is bound");
        if socket.remote.is_some_and(|remote| remote != src) {
            return Err(Error::Refused);
        }
        if socket.queue.len() >= MAX_QUEUED || socket.bytes + payload.len() > self.sh.config.receive_buffer {
            return Err(Error::Limit);
        }
        let datagram = keep(&mut self.sh, src, dst, payload)?;
        socket.bytes += payload.len();
        socket.queue.push_back(datagram);
        self.note_udp(key);
        Ok(())
    }

    fn note_udp(&mut self, key: Key) {
        let socket = self.udp.get_mut(key).expect("the caller has it");
        if !std::mem::replace(&mut socket.listed, true) {
            self.udp_events.push_back(key);
        }
    }

    /// Handles an ICMP error about a datagram that was sent.
    pub(crate) fn udp_error(&mut self, local: SocketAddr, remote: SocketAddr, error: Error) {
        let bound = Endpoint::candidates(local).iter().find_map(|e| self.udp_bound.get(e)).copied();
        if let Some(key) = bound
            && let Some(socket) = self.udp.get_mut(key)
            && socket.remote == Some(remote)
        {
            socket.error = Some(error);
            self.note_udp(key);
        }
    }

    /// Opens a socket. With `remote`, it is only for datagrams to and from there, and
    /// gets the errors of those. Instead of port 0, it gets a free one.
    pub fn bind_udp(
        &mut self,
        local: impl Into<Endpoint>,
        remote: Option<SocketAddr>,
    ) -> Result<UdpHandle, Error> {
        let remote = match remote {
            Some(remote) => Some(
                normalize(remote)
                    .filter(|a| a.port() != 0 && !a.ip().is_unspecified())
                    .ok_or(Error::Malformed)?,
            ),
            None => None,
        };
        let mut local = local.into();
        match &mut local {
            Endpoint::Any => return Err(Error::Malformed),
            Endpoint::Port(port) => {
                if *port == 0 {
                    *port =
                        self.free_port(|stack, port| !stack.udp_bound.contains_key(&Endpoint::Port(port)))?;
                }
            }
            Endpoint::Addr(a) => {
                *a = normalize(*a).ok_or(Error::Malformed)?;
                if remote.is_some_and(|remote| remote.is_ipv4() != a.is_ipv4()) {
                    return Err(Error::Malformed);
                }
                if !a.ip().is_unspecified() && !self.sh.config.any_ip && !self.is_local(a.ip()) {
                    return Err(Error::NoSourceAddress);
                }
                if a.port() == 0 {
                    let ip = a.ip();
                    a.set_port(self.free_port(|stack, port| {
                        !stack.udp_bound.contains_key(&Endpoint::Addr(SocketAddr::new(ip, port)))
                    })?);
                }
            }
        }
        if self.udp_bound.contains_key(&local) {
            return Err(Error::AddressInUse);
        }
        if self.udp.len() >= self.sh.config.max_udp_sockets || !self.sh.mem.reserve(SOCKET_CHARGE) {
            return Err(Error::Limit);
        }
        let socket =
            UdpSocket { local, remote, queue: VecDeque::new(), bytes: 0, error: None, listed: false };
        let key = self.udp.insert(socket);
        self.udp_bound.insert(local, key);
        Ok(UdpHandle(key))
    }

    /// What a socket is bound to.
    pub fn udp_local(&self, handle: UdpHandle) -> Result<Endpoint, Error> {
        self.udp.get(handle.0).map(|socket| socket.local).ok_or(Error::InvalidHandle)
    }

    /// The next datagram for a socket, or an error for one that it has sent.
    pub fn udp_recv(&mut self, handle: UdpHandle) -> Result<Datagram, Error> {
        let socket = self.udp.get_mut(handle.0).ok_or(Error::InvalidHandle)?;
        if let Some(error) = socket.error.take() {
            return Err(error);
        }
        let datagram = socket.queue.pop_front().ok_or(Error::WouldBlock)?;
        socket.bytes -= datagram.payload.len();
        self.sh.mem.release(datagram.charge());
        self.wake();
        Ok(datagram)
    }

    /// Sends a datagram from a socket, to `to` or to where it is connected.
    pub fn udp_send(
        &mut self,
        now: Instant,
        handle: UdpHandle,
        to: Option<SocketAddr>,
        payload: &[u8],
    ) -> Result<(), Error> {
        let socket = self.udp.get(handle.0).ok_or(Error::InvalidHandle)?;
        let to = to.map(|to| normalize(to).ok_or(Error::Malformed)).transpose()?;
        let to = match (to, socket.remote) {
            (Some(to), Some(remote)) if to != remote => return Err(Error::Malformed),
            (to, remote) => to.or(remote).ok_or(Error::Malformed)?,
        };
        let from = match socket.local {
            Endpoint::Addr(a) => a,
            Endpoint::Port(port) => {
                let own = self.local_addr(None, to)?;
                SocketAddr::new(own.ip(), port)
            }
            Endpoint::Any => unreachable!("`bind_udp` does not accept it"),
        };
        self.send_udp(now, from, to, payload)
    }

    /// Closes a socket.
    pub fn udp_close(&mut self, handle: UdpHandle) -> Result<(), Error> {
        let socket = self.udp.remove(handle.0).ok_or(Error::InvalidHandle)?;
        self.udp_bound.remove(&socket.local);
        self.udp_events.retain(|&key| key != handle.0);
        let queued: usize = socket.queue.iter().map(Datagram::charge).sum();
        self.sh.mem.release(SOCKET_CHARGE + queued);
        self.wake();
        Ok(())
    }

    /// The next datagram that is for no socket, with
    /// [`Config::forward_udp`](crate::Config::forward_udp).
    pub fn poll_datagram(&mut self) -> Option<Datagram> {
        let datagram = self.datagrams.pop_front()?;
        self.sh.mem.release(datagram.charge());
        self.wake();
        Some(datagram)
    }

    /// Sends a datagram, in fragments if necessary. No socket is needed for this. With
    /// [`Config::any_ip`](crate::Config::any_ip), `src` can be any address, as it has
    /// to be for the answer to a forwarded datagram.
    ///
    /// An [`Error::WouldBlock`] means that too many packets wait for the device.
    pub fn send_udp(
        &mut self,
        now: Instant,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
    ) -> Result<(), Error> {
        self.tick(now);
        let dst = normalize(dst).filter(|a| a.port() != 0 && !a.ip().is_unspecified());
        let dst = dst.ok_or(Error::Malformed)?;
        let src = self.local_addr(Some(src), dst)?;
        if src.port() == 0 {
            return Err(Error::Malformed);
        }
        let len = 8 + payload.len();
        if len > if src.is_ipv4() { 65_515 } else { 65_535 } {
            return Err(Error::TooLarge);
        }
        let checksums = self.sh.config.transport_checksums;
        let result = self.send_datagram(src.ip(), dst.ip(), UDP, len, |b| {
            put16(b, 0, src.port());
            put16(b, 2, dst.port());
            put16(b, 4, len as u16);
            put16(b, 6, 0);
            b[8..].copy_from_slice(payload);
            // It is optional for IPv4 only.
            if checksums || src.is_ipv6() {
                let sum = transport_checksum(src.ip(), dst.ip(), UDP, b);
                put16(b, 6, if sum == 0 { 0xffff } else { sum });
            }
        });
        self.wake();
        result
    }

    /// Tells the sender of a forwarded datagram that nobody takes it.
    pub fn reject_datagram(&mut self, now: Instant, datagram: &Datagram) {
        self.tick(now);
        let mut b = vec![0; 8 + datagram.payload.len()];
        put16(&mut b, 0, datagram.src.port());
        put16(&mut b, 2, datagram.dst.port());
        put16(&mut b, 4, 8 + datagram.payload.len() as u16);
        b[8..].copy_from_slice(&datagram.payload);
        self.send_unreachable(datagram.src.ip(), datagram.dst.ip(), UDP, &b, true);
        self.wake();
    }
}

fn keep(sh: &mut Shared, src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Result<Datagram, Error> {
    if !sh.mem.reserve(payload.len() + DATAGRAM_CHARGE) {
        return Err(Error::Limit);
    }
    Ok(Datagram { src, dst, payload: payload.to_vec() })
}
