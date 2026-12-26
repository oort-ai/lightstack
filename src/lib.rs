//! A TCP/IP stack for user space: for TUN devices, transparent proxies, sandboxes
//! and virtual machines.
//!
//! [`Stack`] is where to begin. It does no I/O, starts no threads and never looks at a
//! clock. It belongs to an event loop, which gives it packets and the time, and asks
//! what there is to do:
//!
//! 1. [`Stack::receive`] takes the packets of the device,
//! 2. [`Stack::poll_timers`] does what is due,
//! 3. [`Stack::poll_event`] says which connections and sockets have changed, and
//!    [`Stack::poll_datagram`] and [`Stack::poll_ping`] have what is to be forwarded,
//! 4. [`Stack::poll_transmit`] returns packets for the device,
//! 5. [`Stack::poll_delay`] says how long the loop can sleep.
//!
//! No call blocks, and none calls back. What cannot be done yet is an
//! [`Error::WouldBlock`], and an [`Event`] follows when it can.
//!
//! This is a proxy that accepts connections to any address. The peer gets its SYN-ACK
//! only from [`Tcp::confirm`], and so not before the proxy knows that it can reach the
//! other side:
//!
//! ```
//! use lightstack::{Accept, Config, Endpoint, Error, Event, Reject, Stack};
//! use std::time::Instant;
//!
//! let config = Config { any_ip: true, mtu: 15000, ..Config::default() };
//! let mut stack = Stack::new(config, Instant::now())?;
//! stack.listen(Endpoint::Any, Accept::Deferred)?;
//!
//! // One round of the event loop.
//! # let (from_device, mut to_device) = (Vec::<Vec<u8>>::new(), Vec::new());
//! # let reachable = |_| true;
//! let now = Instant::now();
//! for packet in from_device {
//!     // An error only says why a packet was dropped.
//!     let _ = stack.receive(now, &packet);
//! }
//! stack.poll_timers(now);
//! while let Some(event) = stack.poll_event() {
//!     match event {
//!         Event::Incoming(handle) => {
//!             let mut tcp = stack.tcp(now, handle)?;
//!             if reachable(tcp.local_addr()) {
//!                 tcp.confirm()?;
//!             } else {
//!                 tcp.reject(Reject::Reset)?;
//!             }
//!         }
//!         Event::Readable(handle) => {
//!             let mut buf = [0; 4096];
//!             match stack.tcp(now, handle)?.recv(&mut buf) {
//!                 Ok(0) => println!("the peer has sent everything"),
//!                 Ok(n) => println!("{n} bytes"),
//!                 Err(Error::WouldBlock) => {}
//!                 Err(e) => println!("{e}"),
//!             }
//!         }
//!         Event::Closed(handle) => stack.tcp(now, handle)?.close(),
//!         _ => {}
//!     }
//! }
//! while let Some(packet) = stack.poll_transmit(now) {
//!     to_device.push(packet.to_vec());
//!     stack.recycle(packet);
//! }
//! let timeout = stack.poll_delay(now);
//! # Ok::<(), Error>(())
//! ```
//!
//! `examples/mio_relay` is a complete relay between a guest and sockets of the host.
//!
//! # Limits
//!
//! Everything that a peer can make grow has a limit in the [`Config`]: connections,
//! those that are not established yet, sockets, fragments, packets that wait, answers by
//! ICMP, and the memory for all of it. At a limit, packets are dropped and writers
//! wait, and [`Stack::stats`] counts it.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod config;
pub mod congestion;
mod error;
mod fair_queue;
mod fragment;
mod icmp;
mod memory;
mod output;
pub mod recovery;
mod shared;
mod stack;
mod stats;
mod tcp;
mod udp;
mod util;
pub mod wire;

pub use config::{Config, ConfigError, Scheduler};
pub use congestion::CongestionControl;
pub use error::Error;
pub use icmp::{Ping, PingReply};
pub use output::OutPacket;
pub use recovery::LossRecovery;
pub use stack::{Accept, Endpoint, Event, Stack, TcpHandle, UdpHandle};
pub use stats::Stats;
pub use tcp::{Reject, Tcp, TcpInfo, TcpState};
pub use udp::Datagram;
pub use wire::SackBlock;
