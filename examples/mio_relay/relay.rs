//! A transparent proxy: whatever a guest connects to, the relay connects to in its
//! place, with an ordinary socket of the host.
//!
//! Everything happens in one thread that sleeps in [`mio::Poll`]. The guest's packets
//! come and go through channels here. With a TUN device or the socket of a virtual
//! machine, that would be one more source of events.

use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, TryRecvError};
use std::time::{Duration, Instant};

use lightstack::{Accept, Config, Datagram, Endpoint, Error, Event, Reject, Stack, TcpHandle, TcpState};
use mio::net::{TcpStream, UdpSocket};
use mio::{Events, Interest, Poll, Token, Waker};

/// Large packets cost less for each byte, and nothing here is limited to 1500.
pub const MTU: usize = 15_000;
const MAX_UDP: usize = 256;
const UDP_IDLE: Duration = Duration::from_secs(60);
const WAKE: Token = Token(0);

/// Decides where a connection really goes, or that it must not.
pub type Route = Box<dyn FnMut(SocketAddr) -> Option<SocketAddr> + Send>;

struct TcpFlow {
    handle: TcpHandle,
    socket: TcpStream,
    connecting: bool,
    /// Whether the socket may have data, or room.
    readable: bool,
    writable: bool,
    /// Whether there is nothing more from the socket, or from the guest.
    socket_done: bool,
    guest_done: bool,
}

struct UdpFlow {
    guest: SocketAddr,
    remote: SocketAddr,
    socket: UdpSocket,
    last_used: Instant,
}

pub struct Relay {
    poll: Poll,
    stack: Stack,
    route: Route,
    from_guest: Receiver<Vec<u8>>,
    to_guest: Sender<Vec<u8>>,
    tcp: HashMap<Token, TcpFlow>,
    tokens: HashMap<TcpHandle, Token>,
    udp: HashMap<Token, UdpFlow>,
    next_token: usize,
    /// The connections that something has happened to.
    active: Vec<Token>,
    buffer: Vec<u8>,
}

impl Relay {
    /// The [`Waker`] has to be used after something was sent to `from_guest`, and after
    /// its sender was dropped, which ends the relay.
    pub fn new(
        route: Route,
        from_guest: Receiver<Vec<u8>>,
        to_guest: Sender<Vec<u8>>,
    ) -> io::Result<(Self, Arc<Waker>)> {
        let poll = Poll::new()?;
        let waker = Arc::new(Waker::new(poll.registry(), WAKE)?);
        let config = Config {
            any_ip: true,
            forward_udp: true,
            mtu: MTU,
            // The guest is on the same machine: there is nothing to wait for.
            delayed_ack: Duration::ZERO,
            send_buffer: 256 << 10,
            max_receive_buffer: 256 << 10,
            max_connections: 1024,
            memory_limit: 64 << 20,
            ..Config::default()
        };
        let mut stack = Stack::new(config, Instant::now()).map_err(io::Error::other)?;
        stack.listen(Endpoint::Any, Accept::Deferred).map_err(io::Error::other)?;
        let relay = Relay {
            poll,
            stack,
            route,
            from_guest,
            to_guest,
            tcp: HashMap::new(),
            tokens: HashMap::new(),
            udp: HashMap::new(),
            next_token: 1,
            active: Vec::new(),
            buffer: vec![0; 65_535],
        };
        Ok((relay, waker))
    }

    /// Works until the guest is gone.
    pub fn run(mut self) -> io::Result<()> {
        let mut events = Events::with_capacity(256);
        loop {
            let mut timeout = self.stack.poll_delay(Instant::now());
            if !self.udp.is_empty() {
                timeout = Some(timeout.unwrap_or(UDP_IDLE).min(UDP_IDLE));
            }
            match self.poll.poll(&mut events, timeout) {
                Err(e) if e.kind() != ErrorKind::Interrupted => return Err(e),
                _ => {}
            }
            let now = Instant::now();
            for event in &events {
                let token = event.token();
                if let Some(flow) = self.tcp.get_mut(&token) {
                    flow.readable |= event.is_readable() || event.is_read_closed() || event.is_error();
                    flow.writable |= event.is_writable() || event.is_write_closed() || event.is_error();
                    self.active.push(token);
                } else if self.udp.contains_key(&token) {
                    self.read_udp(token, now);
                }
            }
            loop {
                match self.from_guest.try_recv() {
                    // The error only says why a packet was of no use.
                    Ok(packet) => drop(self.stack.receive(now, &packet)),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return Ok(()),
                }
            }
            self.stack.poll_timers(now);
            // What is relayed can lead to more events, and what is sent makes room.
            loop {
                self.handle_events(now);
                if self.active.is_empty() && !self.transmit(now) {
                    break;
                }
                self.active.sort_unstable();
                self.active.dedup();
                for token in std::mem::take(&mut self.active) {
                    self.relay(token, now);
                }
            }
            self.udp.retain(|_, flow| now.duration_since(flow.last_used) < UDP_IDLE);
        }
    }

    fn token(&mut self) -> Token {
        self.next_token += 1;
        Token(self.next_token)
    }

    /// Returns whether there was anything to send.
    fn transmit(&mut self, now: Instant) -> bool {
        let mut any = false;
        while let Some(packet) = self.stack.poll_transmit(now) {
            any = true;
            // If the guest is gone, the next `try_recv` finds out.
            let _ = self.to_guest.send(packet.to_vec());
            self.stack.recycle(packet);
        }
        any
    }

    fn handle_events(&mut self, now: Instant) {
        while let Some(event) = self.stack.poll_event() {
            match event {
                Event::Incoming(handle) => self.connect(handle, now),
                Event::Readable(handle) | Event::Writable(handle) | Event::Connected(handle) => {
                    self.active.extend(self.tokens.get(&handle));
                }
                Event::Closed(handle) => match self.tokens.get(&handle) {
                    Some(&token) => self.active.push(token),
                    None => self.stack.tcp(now, handle).into_iter().for_each(|tcp| tcp.close()),
                },
                _ => {}
            }
        }
        while let Some(datagram) = self.stack.poll_datagram() {
            self.write_udp(datagram, now);
        }
    }

    /// The guest wants to connect. It gets no answer until the remote side has given one.
    fn connect(&mut self, handle: TcpHandle, now: Instant) {
        let token = self.token();
        let Ok(tcp) = self.stack.tcp(now, handle) else { return };
        let Some(remote) = (self.route)(tcp.local_addr()) else {
            let _ = tcp.reject(Reject::Reset);
            return;
        };
        let socket = TcpStream::connect(remote).and_then(|mut socket| {
            let interest = Interest::READABLE | Interest::WRITABLE;
            self.poll.registry().register(&mut socket, token, interest)?;
            Ok(socket)
        });
        let Ok(socket) = socket else {
            let _ = tcp.reject(Reject::Unreachable);
            return;
        };
        self.tokens.insert(handle, token);
        let flow = TcpFlow {
            handle,
            socket,
            connecting: true,
            readable: false,
            writable: false,
            socket_done: false,
            guest_done: false,
        };
        self.tcp.insert(token, flow);
    }

    /// Moves what can be moved, and ends the connection if it is over.
    fn relay(&mut self, token: Token, now: Instant) {
        let Some(flow) = self.tcp.get_mut(&token) else { return };
        if copy(&mut self.stack, flow, now) {
            return;
        }
        let mut flow = self.tcp.remove(&token).expect("it was just there");
        self.tokens.remove(&flow.handle);
        let _ = self.poll.registry().deregister(&mut flow.socket);
        let Ok(tcp) = self.stack.tcp(now, flow.handle) else { return };
        if tcp.state() == TcpState::Pending {
            let _ = tcp.reject(Reject::Reset);
        } else if flow.socket_done && flow.guest_done {
            tcp.close();
        } else {
            tcp.abort();
        }
    }

    fn write_udp(&mut self, datagram: Datagram, now: Instant) {
        let (guest, remote) = (datagram.src, datagram.dst);
        let known = self.udp.iter().find(|(_, flow)| (flow.guest, flow.remote) == (guest, remote));
        let token = known.map(|(&token, _)| token).or_else(|| self.open_udp(guest, remote, now));
        let Some(flow) = token.and_then(|token| self.udp.get_mut(&token)) else {
            return self.stack.reject_datagram(now, &datagram);
        };
        flow.last_used = now;
        // Datagrams can get lost. That there is nobody shows when reading.
        let _ = flow.socket.send(&datagram.payload);
    }

    fn open_udp(&mut self, guest: SocketAddr, remote: SocketAddr, now: Instant) -> Option<Token> {
        if self.udp.len() >= MAX_UDP {
            let oldest = *self.udp.iter().min_by_key(|(_, flow)| flow.last_used)?.0;
            self.udp.remove(&oldest);
        }
        let to = (self.route)(remote)?;
        let any = if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let socket = StdUdpSocket::bind(any).ok()?;
        socket.set_nonblocking(true).ok()?;
        socket.connect(to).ok()?;
        let mut socket = UdpSocket::from_std(socket);
        let token = self.token();
        self.poll.registry().register(&mut socket, token, Interest::READABLE).ok()?;
        self.udp.insert(token, UdpFlow { guest, remote, socket, last_used: now });
        Some(token)
    }

    fn read_udp(&mut self, token: Token, now: Instant) {
        let Some(flow) = self.udp.get_mut(&token) else { return };
        loop {
            match flow.socket.recv(&mut self.buffer) {
                Ok(n) => {
                    flow.last_used = now;
                    // The answer has to come from where the guest has sent to.
                    let _ = self.stack.send_udp(now, flow.remote, flow.guest, &self.buffer[..n]);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => return,
                Err(_) => {
                    self.udp.remove(&token);
                    return;
                }
            }
        }
    }
}

/// Copies in both directions, and returns whether the connection goes on.
fn copy(stack: &mut Stack, flow: &mut TcpFlow, now: Instant) -> bool {
    let Ok(mut tcp) = stack.tcp(now, flow.handle) else { return false };
    if flow.connecting {
        if tcp.error().is_some() || flow.socket.take_error().is_ok_and(|e| e.is_some()) {
            return false;
        }
        match flow.socket.peer_addr() {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotConnected => return true,
            Err(_) => return false,
        }
        flow.connecting = false;
        let _ = flow.socket.set_nodelay(true);
        if tcp.confirm().is_err() {
            return false;
        }
    }
    while flow.writable && !flow.guest_done {
        let socket = &mut flow.socket;
        let result = tcp.recv_with(|data| {
            if data.is_empty() {
                return (0, Ok(None));
            }
            let result = socket.write(data);
            (*result.as_ref().unwrap_or(&0), result.map(Some))
        });
        match result {
            Ok(Ok(None)) => {
                flow.guest_done = true;
                let _ = flow.socket.shutdown(std::net::Shutdown::Write);
            }
            Ok(Ok(Some(_))) => {}
            Ok(Err(e)) if e.kind() == ErrorKind::Interrupted => {}
            Ok(Err(e)) if e.kind() == ErrorKind::WouldBlock => flow.writable = false,
            Err(Error::WouldBlock) => break,
            Ok(Err(_)) | Err(_) => return false,
        }
    }
    while flow.readable && !flow.socket_done {
        let socket = &mut flow.socket;
        let result = tcp.send_with(1 << 16, |room| {
            let result = socket.read(room);
            (*result.as_ref().unwrap_or(&0), result)
        });
        match result {
            Ok(Ok(0)) => {
                flow.socket_done = true;
                tcp.shutdown_write();
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) if e.kind() == ErrorKind::Interrupted => {}
            Ok(Err(e)) if e.kind() == ErrorKind::WouldBlock => flow.readable = false,
            Err(Error::WouldBlock) => break,
            Ok(Err(_)) | Err(_) => return false,
        }
    }
    !(flow.socket_done && flow.guest_done)
}
