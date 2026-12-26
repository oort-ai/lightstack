//! A guest without a network of its own that talks to servers of the host.
//!
//! ```text
//! cargo run --release --example mio_relay
//! ```
//!
//! The guest connects to addresses that exist nowhere, 203.0.113.1 for example. The
//! relay takes its packets for any address, and connects to a server on this
//! machine instead. The guest gets its SYN-ACK only when that has worked. `relay.rs`
//! is the part to copy from.

mod guest;
mod relay;

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::time::Instant;

fn main() -> io::Result<()> {
    // Two servers that send back what they get.
    let tcp = TcpListener::bind("127.0.0.1:0")?;
    let udp = UdpSocket::bind("127.0.0.1:0")?;
    let (tcp_port, udp_port) = (tcp.local_addr()?.port(), udp.local_addr()?.port());
    std::thread::spawn(move || {
        for stream in tcp.incoming() {
            std::thread::spawn(move || echo(stream?));
        }
    });
    std::thread::spawn(move || {
        let mut buf = [0; 65_535];
        while let Ok((n, from)) = udp.recv_from(&mut buf) {
            let _ = udp.send_to(&buf[..n], from);
        }
    });

    let route = move |to: SocketAddr| {
        println!("the guest wants to reach {to}");
        match to.port() {
            7 => Some(SocketAddr::from(([127, 0, 0, 1], tcp_port))),
            53 => Some(SocketAddr::from(([127, 0, 0, 1], udp_port))),
            _ => None,
        }
    };
    let mut guest = guest::Guest::start(Box::new(route))?;

    let server = "203.0.113.1:7".parse().unwrap();
    let start = Instant::now();
    let connection = guest.connect(server)?;
    println!("connected after {:?}", start.elapsed());

    let data: Vec<u8> = (0..64 << 20).map(|i: u32| (i / 7) as u8).collect();
    let start = Instant::now();
    assert!(guest.exchange(connection, &data)? == data);
    let rate = 2.0 * data.len() as f64 * 8.0 / start.elapsed().as_secs_f64() / 1e9;
    println!("64 MiB went there and back at {rate:.1} Gbit/s");

    let socket = guest.stack.bind_udp(0, None).map_err(io::Error::other)?;
    let resolver = "203.0.113.2:53".parse().unwrap();
    let answer = guest.ask(socket, resolver, b"who is it?")?;
    println!("a datagram came back: {}", String::from_utf8_lossy(&answer));

    let refused = guest.connect("203.0.113.1:25".parse().unwrap()).unwrap_err();
    println!("port 25: {refused}");
    Ok(())
}

fn echo(mut stream: std::net::TcpStream) -> io::Result<()> {
    let mut buf = vec![0; 1 << 16];
    loop {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        stream.write_all(&buf[..n])?;
    }
}
