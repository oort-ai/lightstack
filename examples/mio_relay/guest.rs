//! A guest for the relay: another stack, in a thread of its own, with calls that block.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use lightstack::{Config, Error, Stack, TcpHandle, UdpHandle};
use mio::Waker;

use crate::relay::{MTU, Relay, Route};

pub struct Guest {
    pub stack: Stack,
    to_relay: Option<Sender<Vec<u8>>>,
    from_relay: Receiver<Vec<u8>>,
    waker: Arc<Waker>,
    relay: Option<JoinHandle<io::Result<()>>>,
}

impl Guest {
    /// Starts a relay, and a guest behind it.
    pub fn start(route: Route) -> io::Result<Self> {
        let (to_relay, from_guest) = channel();
        let (to_guest, from_relay) = channel();
        let (relay, waker) = Relay::new(route, from_guest, to_guest)?;
        let config = Config {
            addresses: vec!["10.0.2.15".parse().unwrap(), "fd00::15".parse().unwrap()],
            mtu: MTU,
            ..Config::default()
        };
        Ok(Guest {
            stack: Stack::new(config, Instant::now()).map_err(io::Error::other)?,
            to_relay: Some(to_relay),
            from_relay,
            waker,
            relay: Some(std::thread::spawn(|| relay.run())),
        })
    }

    /// Exchanges packets until `f` has a result.
    pub fn wait<R>(&mut self, mut f: impl FnMut(&mut Stack, Instant) -> Option<R>) -> io::Result<R> {
        let start = Instant::now();
        loop {
            let now = Instant::now();
            if now - start > Duration::from_secs(30) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.stack.poll_timers(now);
            let result = f(&mut self.stack, now);
            let mut any = false;
            while let Some(packet) = self.stack.poll_transmit(now) {
                any = true;
                let _ = self.to_relay.as_ref().expect("it is not dropped yet").send(packet.into_vec());
            }
            if any {
                self.waker.wake()?;
            }
            if let Some(result) = result {
                return Ok(result);
            }
            let timeout = self.stack.poll_delay(now).unwrap_or(Duration::from_secs(1));
            let mut next = match self.from_relay.recv_timeout(timeout.min(Duration::from_secs(1))) {
                Ok(packet) => Some(packet),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return Err(io::ErrorKind::BrokenPipe.into()),
            };
            while let Some(packet) = next {
                let _ = self.stack.receive(Instant::now(), &packet);
                next = self.from_relay.try_recv().ok();
            }
        }
    }

    pub fn connect(&mut self, to: SocketAddr) -> io::Result<TcpHandle> {
        let handle = self.stack.connect(Instant::now(), None, to).map_err(io::Error::other)?;
        self.wait(|stack, now| {
            let tcp = stack.tcp(now, handle).ok()?;
            if let Some(e) = tcp.error() {
                tcp.close();
                return Some(Err(e.into()));
            }
            (tcp.state() == lightstack::TcpState::Established).then_some(Ok(handle))
        })?
    }

    /// Sends everything while it reads the answer to the end.
    pub fn exchange(&mut self, handle: TcpHandle, data: &[u8]) -> io::Result<Vec<u8>> {
        let (mut sent, mut answer, mut buf) = (0, Vec::new(), vec![0; 1 << 16]);
        let result: Result<(), Error> = self.wait(|stack, now| {
            let mut tcp = stack.tcp(now, handle).ok()?;
            while sent < data.len() {
                match tcp.send(&data[sent..]) {
                    Ok(n) => sent += n,
                    Err(Error::WouldBlock) => break,
                    Err(e) => return Some(Err(e)),
                }
            }
            if sent == data.len() {
                tcp.shutdown_write();
            }
            loop {
                match tcp.recv(&mut buf) {
                    Ok(0) => {
                        tcp.close();
                        return Some(Ok(()));
                    }
                    Ok(n) => answer.extend(&buf[..n]),
                    Err(Error::WouldBlock) => return None,
                    Err(e) => return Some(Err(e)),
                }
            }
        })?;
        result?;
        Ok(answer)
    }

    /// Sends a datagram and waits for an answer.
    pub fn ask(&mut self, socket: UdpHandle, to: SocketAddr, data: &[u8]) -> io::Result<Vec<u8>> {
        self.stack.udp_send(Instant::now(), socket, Some(to), data).map_err(io::Error::other)?;
        let answer = self.wait(|stack, _| match stack.udp_recv(socket) {
            Err(Error::WouldBlock) => None,
            result => Some(result),
        })??;
        if answer.src != to {
            return Err(io::Error::other(format!("an answer from {}", answer.src)));
        }
        Ok(answer.payload)
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        self.to_relay = None;
        let _ = self.waker.wake();
        if let Some(relay) = self.relay.take() {
            let _ = relay.join();
        }
    }
}
