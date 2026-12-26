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
| TCP, MTU 1500 | 17.9 Gbit/s | **28.3 Gbit/s** |
| TCP, MTU 15000 | 29.7 Gbit/s | **45.4 Gbit/s** |
| TCP, MTU 15000, without checksums | 34.0 Gbit/s | **54.5 Gbit/s** |
| TCP, MTU 1500, with GSO | 31.1 Gbit/s | **44.1 Gbit/s** |
| Request and answer of 100 bytes | 1.27 µs | **0.73 µs** |
| 100 bytes on one of 100 connections | **0.84 µs** | 7.8 µs |
| 100 bytes on one of 8000 connections | **1.59 µs** | 696 µs |
| Connections, opened and closed | 264 000 /s | **533 000 /s** |
| Datagrams of 1400 bytes | 2.9 million/s | **3.6 million/s** |

Higher is better, except for times. These are medians of three runs on a virtual machine
in the cloud (Intel Xeon, 2.1 GHz). Other machines have other numbers.

**smoltcp is faster with few connections**, by 1.4 to 1.7 times for TCP data. It writes a
packet only when the device takes it, while lightstack queues packets, keeps a record of
each segment in flight, and accounts for all memory. **lightstack is faster with many
connections**: smoltcp looks at each of its sockets every time it is polled, and
lightstack only at those that have something to do.

What to know about the comparison:

- Both use CUBIC, buffers of up to 1 MiB, delayed acknowledgements, a queue of 16
  packets, and checksums that are computed, but not verified for TCP and UDP. With the
  default queue of 1024 packets, lightstack is up to a quarter slower, since fewer packets stay
  in the caches. With a queue of a single packet, smoltcp is faster for large packets and
  slower for small ones.
- smoltcp has buffers of a fixed size: 1 MiB for bulk data, but 4 KiB with 100 and 8000
  connections. Those of lightstack grow when they are needed.
- smoltcp opens and closes the same two sockets again and again, and lightstack makes new
  connections. smoltcp has a UDP socket, and lightstack forwards datagrams without one.
- There are no losses here. How the two recover from them is not compared, and neither are
  BBR and RACK-TLP, which smoltcp does not have. With these, lightstack moves 15.6 Gbit/s
  at an MTU of 1500.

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
