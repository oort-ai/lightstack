/// What a [`Stack`](crate::Stack) did so far, and what it uses now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stats {
    /// Packets from the device.
    pub packets_in: u64,
    /// Packets for the device.
    pub packets_out: u64,
    /// Packets from the device that were malformed, damaged or not for the stack.
    pub invalid: u64,
    /// Packets from the device that came too fast.
    pub rate_limited: u64,
    /// Packets from the device, or parts of them, for which there was no room.
    pub overload_drops: u64,
    /// Packets that waited for the device and gave way to others.
    pub queue_drops: u64,
    /// TCP segments that were sent again.
    pub retransmissions: u64,
    /// TCP resets that were sent.
    pub resets_sent: u64,
    /// TCP resets that arrived.
    pub resets_received: u64,

    /// TCP connections now, in any state.
    pub connections: usize,
    /// Those that were not established yet.
    pub pending_connections: usize,
    /// UDP sockets now.
    pub udp_sockets: usize,
    /// Datagrams that wait for the rest of their fragments.
    pub fragment_groups: usize,
    /// Packets that wait for the device. Connections can have more to send, so only
    /// [`Stack::poll_transmit`](crate::Stack::poll_transmit) knows whether this is all.
    pub queued_packets: usize,
    /// Bytes that wait for the device.
    pub queued_bytes: usize,
    /// The memory in use, including buffers that are kept for later.
    pub memory: usize,
    /// The part of it that is only kept for later.
    pub memory_cached: usize,
}
