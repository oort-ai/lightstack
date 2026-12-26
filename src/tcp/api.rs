use std::net::SocketAddr;

use super::{Conn, TcpInfo, TcpState};
use crate::error::Error;
use crate::stack::{Stack, TcpHandle};

/// How to refuse a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// As if nothing listened there.
    Reset,
    /// As if there was no way to the destination.
    Unreachable,
    /// Without an answer. The peer tries again, and gives up after a while.
    Drop,
}

/// A connection, borrowed from its stack. See [`Stack::tcp`].
///
/// Nothing here blocks. Where it would, there is an [`Error::WouldBlock`], and later
/// an [`Event`](crate::Event).
pub struct Tcp<'a> {
    pub(crate) stack: &'a mut Stack,
    pub(crate) handle: TcpHandle,
}

impl Tcp<'_> {
    fn conn(&self) -> &Conn {
        self.stack.conns.get(self.handle.0).expect("`Stack::tcp` has checked it")
    }

    fn with<R>(&mut self, f: impl FnOnce(&mut Conn, &mut crate::shared::Shared) -> R) -> R {
        let conn = self.stack.conns.get_mut(self.handle.0).expect("`Stack::tcp` has checked it");
        let result = f(conn, &mut self.stack.sh);
        self.stack.settle(self.handle.0);
        self.stack.wake();
        result
    }

    /// The address on this side. In a transparent proxy, this is where the peer
    /// wants to go.
    pub fn local_addr(&self) -> SocketAddr {
        self.conn().key.local
    }

    /// The address of the peer.
    pub fn remote_addr(&self) -> SocketAddr {
        self.conn().key.remote
    }

    /// The state of the connection.
    pub fn state(&self) -> TcpState {
        self.conn().state
    }

    /// Why the connection is over, if it did not end well.
    pub fn error(&self) -> Option<Error> {
        self.conn().error
    }

    /// Numbers about the connection.
    pub fn info(&self) -> TcpInfo {
        self.conn().info()
    }

    /// Accepts a [pending](TcpState::Pending) connection: only now, the peer gets an
    /// answer to its SYN.
    pub fn confirm(&mut self) -> Result<(), Error> {
        self.with(Conn::confirm)
    }

    /// Refuses a [pending](TcpState::Pending) connection. The handle is then invalid.
    pub fn reject(self, how: Reject) -> Result<(), Error> {
        if self.state() != TcpState::Pending {
            return Err(Error::InvalidState);
        }
        self.stack.reject(self.handle.0, how);
        Ok(())
    }

    /// Queues data, and returns how much of it. If this is not everything, there
    /// is an [`Event::Writable`](crate::Event::Writable) when there is room again.
    ///
    /// Data can be queued before the connection is established.
    pub fn send(&mut self, data: &[u8]) -> Result<usize, Error> {
        self.with(|c, sh| c.send(sh, data))
    }

    /// Lets `f` write up to `max` bytes right into the send buffer, for example from
    /// a socket. It gets less if there is less room in one piece, and returns how much
    /// it has written, and a result.
    ///
    /// ```no_run
    /// # fn f(mut tcp: lightstack::Tcp, mut socket: std::net::TcpStream) -> std::io::Result<()> {
    /// use std::io::Read;
    /// let result = tcp.send_with(1 << 16, |room| {
    ///     let result = socket.read(room);
    ///     (*result.as_ref().unwrap_or(&0), result)
    /// })??;
    /// # Ok(()) }
    /// ```
    ///
    /// # Panics
    ///
    /// If `f` returns that it has written more than there was room for.
    pub fn send_with<R>(&mut self, max: usize, f: impl FnOnce(&mut [u8]) -> (usize, R)) -> Result<R, Error> {
        self.with(|c, sh| {
            let room = c.reserve_send(sh, max)?;
            let limit = c.tx.len() + room;
            let spare = c.tx.spare(limit);
            let len = spare.len();
            let (n, result) = f(spare);
            assert!(n <= len, "there was only room for {len} bytes");
            c.tx.advance(n);
            if n < len {
                // It had no more, so it does not wait for room.
                (c.write_blocked, c.write_signal, c.memory_waiting) = (false, false, false);
            }
            c.pump(sh);
            c.tx.trim(&mut sh.mem);
            Ok(result)
        })
    }

    /// How much [`send`](Self::send) would take, if there is enough memory.
    pub fn send_capacity(&self) -> usize {
        let c = self.conn();
        if c.write_closed || c.state == TcpState::Closed {
            return 0;
        }
        self.stack.sh.config.send_buffer - c.tx.len()
    }

    /// Reads data. `Ok(0)` means that the peer has no more, unless `buf` is empty.
    /// Data that arrived before the connection broke comes before the error.
    pub fn recv(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        self.with(|c, sh| {
            if !c.check_receive()? {
                return Ok(0);
            }
            let n = buf.len().min(c.rx.len());
            c.rx.copy_out(0, &mut buf[..n]);
            c.consume(sh, n);
            Ok(n)
        })
    }

    /// Lets `f` take data right out of the receive buffer. It gets what is there in
    /// one piece, or nothing if the peer has no more, and returns how much it has
    /// taken, and a result.
    ///
    /// # Panics
    ///
    /// If `f` returns that it has taken more than there was.
    pub fn recv_with<R>(&mut self, f: impl FnOnce(&[u8]) -> (usize, R)) -> Result<R, Error> {
        self.with(|c, sh| {
            c.check_receive()?;
            let data = c.rx.as_slices().0;
            let len = data.len();
            let (n, result) = f(data);
            assert!(n <= len, "there were only {len} bytes");
            c.consume(sh, n);
            Ok(result)
        })
    }

    /// What can be read now, in up to two pieces.
    pub fn peek(&self) -> (&[u8], &[u8]) {
        self.conn().rx.as_slices()
    }

    /// Says that there is nothing more to send, after what was queued. Data can
    /// still be read.
    pub fn shutdown_write(&mut self) {
        self.with(Conn::shutdown_write);
    }

    /// Discards everything that the peer sends from now on, and what was not read.
    pub fn shutdown_read(&mut self) {
        self.with(Conn::shutdown_read);
    }

    /// Ends the connection. What was queued is still sent, and the handle is invalid.
    /// If there is data that was not read, the peer gets a reset, so that it does
    /// not believe that everything was.
    ///
    /// This is also necessary after an [`Event::Closed`](crate::Event::Closed).
    pub fn close(mut self) {
        self.with(Conn::close);
    }

    /// Ends the connection now, with a reset. The handle is then invalid.
    pub fn abort(mut self) {
        self.with(Conn::abort);
    }
}
