use std::net::IpAddr;
use std::time::Duration;

use crate::Error;
use crate::congestion::CongestionControl;
use crate::recovery::LossRecovery;

/// How packets that wait for the device are ordered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Scheduler {
    /// First in, first out.
    #[default]
    Fifo,
    /// Shares the device between the hosts behind it, and between the flows of
    /// each host, by bytes. Queues that stay long are shortened as by CoDel.
    Fair,
}

/// What a [`Stack`](crate::Stack) does, and what it may use.
///
/// ```
/// let config = lightstack::Config { any_ip: true, mtu: 15000, ..Default::default() };
/// assert!(config.validate().is_ok());
/// ```
#[derive(Clone, Debug)]
pub struct Config {
    /// The addresses of the stack. Connections from it use the first of the right family.
    pub addresses: Vec<IpAddr>,
    /// Takes packets for any address, not only for [`addresses`](Self::addresses).
    /// This is what a transparent proxy needs.
    pub any_ip: bool,
    /// The largest packet, with its IP header. The peer's can be lower.
    pub mtu: usize,
    /// Room in front of each packet, for the header of a link or of a device.
    /// See [`OutPacket::with_headroom`](crate::OutPacket::with_headroom).
    pub headroom: usize,
    /// The largest TCP packet that the device segments itself, or 0 if it cannot.
    /// See [`OutPacket::gso_size`](crate::OutPacket::gso_size).
    pub gso_max_size: usize,
    /// Whether TCP and UDP checksums are filled in, and verified. A link that does
    /// not damage packets can do without, if the peer does as well.
    pub transport_checksums: bool,

    /// How fast connections send.
    pub congestion_control: CongestionControl,
    /// How connections find out what got lost.
    pub loss_recovery: LossRecovery,
    /// The order of the packets that wait for the device.
    pub scheduler: Scheduler,
    /// Whether to use TCP timestamps, RFC 7323, with peers that support them.
    pub timestamps: bool,
    /// How long an acknowledgement may wait for more data, or zero.
    pub delayed_ack: Duration,

    /// The most TCP connections, in any state.
    pub max_connections: usize,
    /// The most of them that were not established yet.
    pub max_pending_connections: usize,
    /// The most UDP sockets.
    pub max_udp_sockets: usize,
    /// The most packets that wait for the device. Data of connections is not among them,
    /// but for a few: it waits in the connection until the device takes it.
    pub queue_packets: usize,
    /// The most bytes of packets that wait for the device. By default, this
    /// depends on the other limits.
    pub queue_bytes: Option<usize>,
    /// The most packets taken from the device in a second, or 0 for any number.
    pub input_packets_per_second: u32,
    /// How many of them can come at once. If it is 0, this is the number for a second.
    pub input_packet_burst: u32,
    /// The most ICMP messages sent, or pings forwarded, in a second.
    pub icmp_per_second: u32,
    /// How much a connection keeps to send, or to send again.
    pub send_buffer: usize,
    /// How much a connection takes that was not read yet, at first.
    pub receive_buffer: usize,
    /// What [`receive_buffer`](Self::receive_buffer) can grow to, for a fast connection.
    pub max_receive_buffer: usize,
    /// The most memory for packets, buffers and connections together.
    pub memory_limit: usize,
    /// The most datagrams that are reassembled at the same time.
    pub max_fragment_groups: usize,
    /// The most memory for their fragments.
    pub max_fragment_bytes: usize,
    /// How long fragments wait for the others.
    pub fragment_timeout: Duration,

    /// How long a connection waits to be [confirmed](crate::Tcp::confirm).
    pub accept_timeout: Duration,
    /// How long a handshake may take.
    pub handshake_timeout: Duration,
    /// How long a closed connection guards against late packets.
    pub time_wait: Duration,
    /// How long a closing connection waits for the peer to make progress.
    pub teardown_timeout: Duration,
    /// When to ask an idle peer whether it is still there.
    pub keepalive_idle: Option<Duration>,
    /// How often to ask again.
    pub keepalive_interval: Duration,
    /// How often to ask in vain before giving up.
    pub keepalive_probes: u32,

    /// Hands out datagrams for which there is no socket, instead of refusing them.
    /// See [`Stack::poll_datagram`](crate::Stack::poll_datagram).
    pub forward_udp: bool,
    /// Hands out pings to other addresses, instead of answering them.
    /// See [`Stack::poll_ping`](crate::Stack::poll_ping).
    pub forward_ping: bool,
    /// Makes sequence numbers, ports and the like predictable, for tests. By
    /// default, they are based on random numbers of the operating system.
    pub seed: Option<u64>,
}

impl Default for Config {
    /// For a device on the same machine.
    fn default() -> Self {
        Config {
            addresses: Vec::new(),
            any_ip: false,
            mtu: 1500,
            headroom: 0,
            gso_max_size: 0,
            transport_checksums: true,
            congestion_control: CongestionControl::Cubic,
            loss_recovery: LossRecovery::Classic,
            scheduler: Scheduler::Fifo,
            timestamps: false,
            delayed_ack: Duration::from_millis(20),
            max_connections: 8192,
            max_pending_connections: 1024,
            max_udp_sockets: 1024,
            queue_packets: 1024,
            queue_bytes: None,
            input_packets_per_second: 0,
            input_packet_burst: 0,
            icmp_per_second: 100,
            send_buffer: 1 << 20,
            receive_buffer: 64 << 10,
            max_receive_buffer: 8 << 20,
            memory_limit: 256 << 20,
            max_fragment_groups: 256,
            max_fragment_bytes: 4 << 20,
            fragment_timeout: Duration::from_secs(30),
            accept_timeout: Duration::from_secs(120),
            handshake_timeout: Duration::from_secs(30),
            time_wait: Duration::from_secs(120),
            teardown_timeout: Duration::from_secs(120),
            keepalive_idle: None,
            keepalive_interval: Duration::from_secs(30),
            keepalive_probes: 9,
            forward_udp: false,
            forward_ping: false,
            seed: None,
        }
    }
}

impl Config {
    /// For a tunnel over a network, with its delay and loss.
    pub fn remote_tunnel() -> Self {
        Config {
            congestion_control: CongestionControl::Bbr,
            loss_recovery: LossRecovery::RackTlp,
            send_buffer: 6 << 20,
            receive_buffer: 256 << 10,
            ..Self::default()
        }
    }

    /// Checks the limits. [`Stack::new`](crate::Stack::new) does this too.
    pub fn validate(&self) -> Result<(), ConfigError> {
        const MAX_BUFFER: usize = 1 << 28;
        const SHORTEST: Duration = Duration::from_millis(1);
        let check = |ok: bool, what: &'static str| if ok { Ok(()) } else { Err(ConfigError(what)) };

        check((576..=65_535).contains(&self.mtu), "the MTU must be 576 to 65535")?;
        check(self.headroom <= 256, "the headroom must be at most 256")?;
        check(
            self.gso_max_size == 0 || (self.mtu..=65_535).contains(&self.gso_max_size),
            "the GSO size must be 0, or from the MTU to 65535",
        )?;
        for address in &self.addresses {
            let usable = match address {
                IpAddr::V4(a) => !a.is_broadcast(),
                IpAddr::V6(a) => a.to_ipv4_mapped().is_none(),
            };
            check(
                usable && !address.is_unspecified() && !address.is_multicast(),
                "a local address must be a unicast address",
            )?;
            check(address.is_ipv4() || self.mtu >= 1280, "IPv6 needs an MTU of at least 1280")?;
        }
        check((1..=1 << 20).contains(&self.max_connections), "max_connections must be 1 to 2^20")?;
        check(self.max_pending_connections >= 1, "max_pending_connections must not be 0")?;
        check(self.max_udp_sockets <= 65_535, "max_udp_sockets must be at most 65535")?;
        check((1..=65_536).contains(&self.queue_packets), "queue_packets must be 1 to 65536")?;
        check(
            self.queue_bytes.is_none_or(|n| n >= self.mtu.max(self.gso_max_size)),
            "queue_bytes must have room for a packet",
        )?;
        check((4096..=MAX_BUFFER).contains(&self.send_buffer), "send_buffer must be 4 KiB to 256 MiB")?;
        check(self.send_buffer >= 2 * self.mtu, "send_buffer must have room for two packets")?;
        check(
            4096 <= self.receive_buffer
                && self.receive_buffer <= self.max_receive_buffer
                && self.max_receive_buffer <= MAX_BUFFER,
            "receive_buffer must be 4 KiB to max_receive_buffer, and that at most 256 MiB",
        )?;
        check(self.memory_limit >= 1 << 20, "memory_limit must be at least 1 MiB")?;
        check((1..=65_536).contains(&self.max_fragment_groups), "max_fragment_groups must be 1 to 65536")?;
        check(
            (65_535..=MAX_BUFFER).contains(&self.max_fragment_bytes),
            "max_fragment_bytes must be 64 KiB to 256 MiB",
        )?;
        for time in [
            self.fragment_timeout,
            self.accept_timeout,
            self.handshake_timeout,
            self.time_wait,
            self.teardown_timeout,
            self.keepalive_interval,
            self.keepalive_idle.unwrap_or(SHORTEST),
        ] {
            check(
                (SHORTEST..=Duration::from_secs(365 * 86_400)).contains(&time),
                "timeouts must be a millisecond to a year",
            )?;
        }
        check(self.delayed_ack <= Duration::from_millis(500), "delayed_ack must be at most 500 ms")?;
        check((1..=100).contains(&self.keepalive_probes), "keepalive_probes must be 1 to 100")
    }

    pub(crate) fn output_bytes(&self) -> usize {
        self.queue_bytes.unwrap_or_else(|| (self.mtu * self.queue_packets).max(self.memory_limit / 8))
    }
}

/// Why a [`Config`] cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigError(&'static str);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid configuration: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

impl From<ConfigError> for Error {
    fn from(_: ConfigError) -> Self {
        Error::Malformed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates() {
        assert!(Config::default().validate().is_ok());
        assert!(Config::remote_tunnel().validate().is_ok());
        let v6 = || vec!["2001:db8::1".parse().unwrap()];
        let bad = [
            Config { mtu: 575, ..Config::default() },
            Config { mtu: 65_536, ..Config::default() },
            Config { mtu: 1279, addresses: v6(), ..Config::default() },
            Config { addresses: vec!["224.0.0.1".parse().unwrap()], ..Config::default() },
            Config { addresses: vec!["::ffff:1.2.3.4".parse().unwrap()], ..Config::default() },
            Config { gso_max_size: 1000, ..Config::default() },
            Config { max_connections: 0, ..Config::default() },
            Config { send_buffer: 4095, ..Config::default() },
            Config { receive_buffer: 9 << 20, ..Config::default() },
            Config { memory_limit: 1000, ..Config::default() },
            Config { time_wait: Duration::ZERO, ..Config::default() },
            Config { keepalive_idle: Some(Duration::ZERO), ..Config::default() },
            Config { queue_bytes: Some(1000), ..Config::default() },
        ];
        for config in bad {
            assert!(config.validate().is_err(), "{config:?}");
        }
        assert!(Config { mtu: 1280, addresses: v6(), ..Config::default() }.validate().is_ok());
    }
}
