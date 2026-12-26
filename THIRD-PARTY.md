# Licences

The source files in this repository are under **MIT OR Apache-2.0**
([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)), except for
`src/congestion/bbr.rs`, which is under **BSD-3-Clause** ([LICENSE-BBR](LICENSE-BBR)).
Whoever distributes a binary with this crate has to pass on that notice as well.

| Component | Licence | Source |
|---|---|---|
| The design, algorithms and tests, ported from Go | MIT, © 2018 Asutorufa; released here as MIT OR Apache-2.0 by its author | [yuhaiin](https://github.com/yuhaiin/yuhaiin/tree/0dc1543bce442c5f6e9003592fa2ce26918b48c0/pkg/net/proxy/tun/lightweight), `pkg/net/proxy/tun/lightweight` |
| BBR version 3 | GPL-2.0 OR BSD-3-Clause, used under BSD-3-Clause | [google/bbr](https://github.com/google/bbr/blob/674859761ded9f32690c7bdaf22ef585531452ed/net/ipv4/tcp_bbr3.c), `net/ipv4/tcp_bbr3.c` |

The crate has no dependencies. The tests and the example use
[mio](https://github.com/tokio-rs/mio) (MIT), and a benchmark compares with
[smoltcp](https://github.com/smoltcp-rs/smoltcp) (0BSD).
