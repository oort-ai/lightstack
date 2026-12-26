# lightstack

A small TCP/IP stack for user space, in Rust: for TUN devices, transparent proxies,
sandboxes and virtual machines.

It is a port of the stack that [yuhaiin](https://github.com/yuhaiin/yuhaiin) uses for
its TUN device, and made to fit into the event loop of
[unkernel-aot](https://github.com/oort-ai/unkernel-aot).

- **No I/O.** The stack takes packets and the time, and returns packets and events. It
  works in any event loop, with or without an async runtime.
- **No dependencies**, no C, no `unsafe`.
- **Any IP.** It accepts connections and datagrams to every address, for transparent
  proxies.
- **Deferred SYN-ACK.** A connection is confirmed, or refused, only when you know
  whether the other side can be reached.
- **IPv4 and IPv6**, TCP, UDP and ping, with fragments, path MTU discovery and packets
  of up to 65535 bytes.
- **Limits for everything**: memory, connections, half-open ones, fragments, queues
  and ICMP.

## Use

```toml
[dependencies]
lightstack = { git = "https://github.com/oort-ai/lightstack" }
```

```rust
let config = Config { any_ip: true, mtu: 15000, ..Config::default() };
let mut stack = Stack::new(config, Instant::now())?;
stack.listen(Endpoint::Any, Accept::Deferred)?;

loop {
    let packets = wait_for_packets(stack.poll_delay(Instant::now()));
    let now = Instant::now();
    for packet in packets {
        let _ = stack.receive(now, &packet);
    }
    stack.poll_timers(now);
    while let Some(event) = stack.poll_event() {
        // Event::Incoming(handle) => stack.tcp(now, handle)?.confirm()?, and so on
    }
    while let Some(packet) = stack.poll_transmit(now) {
        send(&packet);
        stack.recycle(packet);
    }
}
```

`cargo doc --open` has the whole of it.
[`examples/mio_relay`](examples/mio_relay/relay.rs) is a complete proxy with
[mio](https://github.com/tokio-rs/mio), in one thread: it connects a guest to sockets of
the host. Try it with `cargo run --release --example mio_relay`.

## What it can do

| | |
|---|---|
| Handshake | deferred confirmation or refusal by RST or ICMP, simultaneous open, window scaling, SACK, optional timestamps |
| Loss recovery | duplicate and selective acknowledgements (`Classic`), RACK-TLP (RFC 8985), D-SACK, undo of needless recoveries, or your own `Detector` |
| Congestion control | CUBIC (RFC 9438) with HyStart++ (RFC 9406), Reno, BBR version 3 with pacing, or your own `Controller` |
| Robustness | challenge ACKs (RFC 5961), PAWS, zero window probes, keepalives, timeouts for closing peers |
| Buffers | they grow with the connection up to a limit, and shrink; `send_with` and `recv_with` avoid a copy |
| UDP | sockets, or datagrams for any address without one (`forward_udp`) |
| ICMP | answers pings or hands them out (`forward_ping`), port and host unreachable, packet too big; limited in number |
| Output | first in, first out, or fair between hosts and flows with CoDel; batches; TCP segmentation by the device (GSO) |

`Config::default()` is for a device on the same machine. `Config::remote_tunnel()` is
for a path with delay and loss, and uses BBR and RACK-TLP.

Not included: ARP, DHCP, DNS and Ethernet, for which `headroom` leaves room in front of each
packet; multicast, ECN and urgent data. IP options are accepted, but ignored.

## Speed

`cargo bench` moves data between two stacks in one thread, without a device. So each
number has the cost of both sides. The same is measured with
[smoltcp](https://github.com/smoltcp-rs/smoltcp) 0.14:

| | lightstack | smoltcp |
|---|---:|---:|
| TCP, MTU 1500 | 18.4 Gbit/s | **28.1 Gbit/s** |
| TCP, MTU 15000 | 47.4 Gbit/s | 45.2 Gbit/s |
| TCP, MTU 15000, without checksums | 57.6 Gbit/s | 56.0 Gbit/s |
| TCP, MTU 1500, with GSO | 49.3 Gbit/s | 46.0 Gbit/s |
| Request and answer of 100 bytes | 1.17 µs | **0.73 µs** |
| 100 bytes on one of 100 connections | **0.75 µs** | 7.67 µs |
| 100 bytes on one of 8000 connections | **1.54 µs** | 693 µs |
| Connections, opened and closed | 302 000 /s | **504 000 /s** |
| Datagrams of 1400 bytes | 2.9 million/s | **3.5 million/s** |

Higher is better, except for times. These are medians of three runs on a virtual machine
in the cloud (Intel Xeon, 2.1 GHz), which differ by up to 10 %. Other machines have other
numbers.

- **Large packets**, or GSO: both are about as fast. Most of the time goes into copies.
- **Small packets on few connections: smoltcp is faster**, by 1.2 to 1.7 times. This is an
  architectural trade-off:
  - **Per-segment tracking**: for every packet in flight, lightstack records segment
    metadata to support BBR, RACK-TLP, SACK, and delivery-rate sampling; smoltcp only
    tracks a few window cursors.
  - **Memory budgets and dynamic buffers**: lightstack accounts for every packet, segment,
    and buffer against a global memory limit and grows/shrinks buffers on demand; smoltcp
    uses fixed pre-allocated buffers with no per-packet accounting.
  - **Scheduling, events, and timers**: lightstack routes packets through an output queue
    (for FIFO/fair scheduling, CoDel, and batching), maintains a timer heap, and emits
    deduplicated events; smoltcp writes packets in place into the device's `TxToken` with
    no intermediate queue or event layer.
  - **Full connection lifecycle**: in the open/close and UDP benchmarks, lightstack
    allocates and tears down real connections (including flow tables and `TIME-WAIT`) and
    forwards datagrams without a pre-bound socket, whereas smoltcp reuses the same two
    pre-allocated sockets in place.
- **Many connections: lightstack is faster.** smoltcp looks at each of its sockets every
  time it is polled, and lightstack only at those that have something to do.

What to know about the comparison:

- Both use CUBIC, buffers of up to 1 MiB, delayed acknowledgements, and checksums that are
  computed, but not verified for TCP and UDP.
- The device for smoltcp takes up to 16 packets at once. With a single one, smoltcp was
  faster for large packets and slower for small ones.
- smoltcp has buffers of a fixed size: 1 MiB for bulk data, but 4 KiB with 100 and 8000
  connections. Those of lightstack grow when they are needed.
- smoltcp opens and closes the same two sockets again and again, and lightstack makes new
  connections. smoltcp has a UDP socket, and lightstack forwards datagrams without one.

### What smoltcp does not have

What these cost, measured in the same way:

| | MTU 1500 | MTU 15000 |
|---|---:|---:|
| CUBIC, as above | 18.4 Gbit/s | 47.4 Gbit/s |
| BBR | 17.8 Gbit/s | 46.2 Gbit/s |
| RACK-TLP | 17.7 Gbit/s | 45.8 Gbit/s |
| BBR and RACK-TLP | 16.0 Gbit/s | 46.6 Gbit/s |
| Fair scheduler | 14.6 Gbit/s | 40.5 Gbit/s |

The stack can also refuse 768 000 connections per second for which the SYN-ACK was
deferred.

What they are good for shows on a link that loses packets. `cargo bench --bench links`
simulates one with 100 Mbit/s and a round trip time of 50 ms, so this does not depend on
the computer. This is the part of the link that one connection uses, by the share of data
packets that get lost at random:

| | no loss | 0.1 % | 1 % | 3 % |
|---|---:|---:|---:|---:|
| CUBIC | 96 % | 11 % | 3 % | 1 % |
| CUBIC, RACK-TLP | 96 % | 10 % | 3 % | 1 % |
| BBR | 93 % | 84 % | 71 % | 16 % |
| BBR, RACK-TLP | 93 % | 86 % | 67 % | 18 % |

CUBIC takes each loss for congestion. BBR tolerates some, but slows down too at 3 %.
RACK-TLP does not help with that, but with short answers, where a loss at the end would
otherwise wait for a timeout. This is the time for answers of 20 KB with 2 % of losses:

| | average | 99 % take at most |
|---|---:|---:|
| CUBIC | 236 ms | 1246 ms |
| CUBIC, RACK-TLP | 170 ms | 511 ms |
| BBR | 131 ms | 1116 ms |
| BBR, RACK-TLP | 73 ms | 421 ms |

## Tests

`cargo test` needs no privileges and no network but the loopback device. Most tests use
a peer that sends and checks single packets, or simulated links with a clock of their
own, with loss, reordering, duplicates and bottlenecks. They have the same result each
time. `FUZZ_SEEDS=3000 cargo test --test limits nonsense` sends more nonsense than
usual.

## Licence

MIT or Apache-2.0, as you prefer, except for `src/congestion/bbr.rs`, which is derived
from [google/bbr](https://github.com/google/bbr) and under BSD-3-Clause. See
[THIRD-PARTY.md](THIRD-PARTY.md).
