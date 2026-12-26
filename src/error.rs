use std::fmt;
use std::io::{self, ErrorKind};

/// What can go wrong, from malformed packets to connections that ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Nothing can be read or written now. An [`Event`](crate::Event) follows when that changes.
    WouldBlock,
    /// A packet, or an argument, that is not well formed.
    Malformed,
    /// A packet whose checksum is wrong.
    Checksum,
    /// A protocol, an option or a destination that the stack does not handle.
    Unsupported,
    /// A limit of the [`Config`](crate::Config) was reached.
    Limit,
    /// A packet or datagram that is larger than allowed.
    TooLarge,
    /// The handle does not refer to anything, or no longer does.
    InvalidHandle,
    /// The operation does not fit the state that the connection is in.
    InvalidState,
    /// Another socket or connection has the address.
    AddressInUse,
    /// The stack has no address to send from.
    NoSourceAddress,
    /// The connection was closed on this side.
    Closed,
    /// The peer refused the connection.
    Refused,
    /// The peer reset the connection.
    Reset,
    /// The peer did not answer in time.
    TimedOut,
    /// The network reported that the destination cannot be reached.
    Unreachable,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::WouldBlock => "the operation would block",
            Error::Malformed => "malformed packet or argument",
            Error::Checksum => "invalid checksum",
            Error::Unsupported => "unsupported protocol, option or destination",
            Error::Limit => "resource limit reached",
            Error::TooLarge => "packet too large",
            Error::InvalidHandle => "invalid handle",
            Error::InvalidState => "operation not possible in this state",
            Error::AddressInUse => "address in use",
            Error::NoSourceAddress => "no source address for this address family",
            Error::Closed => "connection closed",
            Error::Refused => "connection refused",
            Error::Reset => "connection reset by peer",
            Error::TimedOut => "connection timed out",
            Error::Unreachable => "destination unreachable",
        })
    }
}

impl std::error::Error for Error {}

impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        let kind = match e {
            Error::WouldBlock => ErrorKind::WouldBlock,
            Error::Malformed | Error::InvalidHandle | Error::InvalidState => ErrorKind::InvalidInput,
            Error::Checksum => ErrorKind::InvalidData,
            Error::Unsupported => ErrorKind::Unsupported,
            Error::Limit => ErrorKind::OutOfMemory,
            Error::TooLarge => ErrorKind::InvalidInput,
            Error::AddressInUse => ErrorKind::AddrInUse,
            Error::NoSourceAddress => ErrorKind::AddrNotAvailable,
            Error::Closed => ErrorKind::NotConnected,
            Error::Refused => ErrorKind::ConnectionRefused,
            Error::Reset => ErrorKind::ConnectionReset,
            Error::TimedOut => ErrorKind::TimedOut,
            Error::Unreachable => ErrorKind::HostUnreachable,
        };
        io::Error::new(kind, e)
    }
}
