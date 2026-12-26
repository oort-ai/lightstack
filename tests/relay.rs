//! The relay of the example, with real sockets of this machine on the other side.

#[path = "../examples/mio_relay/guest.rs"]
mod guest;
#[path = "../examples/mio_relay/relay.rs"]
mod relay;

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, UdpSocket};
use std::sync::mpsc::channel;
use std::time::Duration;

use guest::Guest;

fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i.wrapping_mul(31) >> 3) as u8).collect()
}

/// A guest whose connections all end up at one address.
fn guest(to: SocketAddr) -> Guest {
    Guest::start(Box::new(move |_| Some(to))).unwrap()
}

#[test]
fn tcp_in_both_directions() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut guest = guest(server.local_addr().unwrap());
    let (request, answer) = (data(3_000_000), data(5_000_000));
    let expected = (request.clone(), answer.clone());
    let thread = std::thread::spawn(move || {
        for stream in server.incoming().take(2) {
            let mut stream = stream.unwrap();
            let mut received = Vec::new();
            // It answers only after it has got everything, through a half-closed connection.
            stream.read_to_end(&mut received).unwrap();
            assert!(received == request);
            stream.write_all(&answer).unwrap();
        }
    });
    for to in ["203.0.113.1:80", "[2001:db8:77::1]:80"] {
        let connection = guest.connect(to.parse().unwrap()).unwrap();
        let answer = guest.exchange(connection, &expected.0).unwrap();
        assert!(answer == expected.1, "{} bytes", answer.len());
    }
    thread.join().unwrap();
}

#[test]
fn many_connections_at_once() {
    const COUNT: usize = 100;
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut guest = guest(server.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in server.incoming() {
            std::thread::spawn(move || {
                let mut stream = stream.unwrap();
                let mut received = Vec::new();
                stream.read_to_end(&mut received).unwrap();
                stream.write_all(&received).unwrap();
            });
        }
    });
    let to = "203.0.113.1:80".parse().unwrap();
    let connections: Vec<_> = (0..COUNT).map(|_| guest.connect(to).unwrap()).collect();
    for (i, connection) in connections.into_iter().enumerate() {
        let request = data(1000 * i + 1);
        assert!(guest.exchange(connection, &request).unwrap() == request);
    }
}

#[test]
fn a_refused_connection_is_refused_to_the_guest() {
    // Nobody listens there any more.
    let to = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let error = guest(to).connect("203.0.113.1:80".parse().unwrap()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
    let mut guest = Guest::start(Box::new(|_| None)).unwrap();
    let error = guest.connect("203.0.113.1:80".parse().unwrap()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
}

#[test]
fn the_guest_learns_only_later_that_it_is_connected() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let to = server.local_addr().unwrap();
    let (allow, allowed) = channel::<()>();
    // The decision takes a while.
    let route = move |_| {
        allowed.recv().unwrap();
        Some(to)
    };
    let mut guest = Guest::start(Box::new(route)).unwrap();
    let handle =
        guest.stack.connect(std::time::Instant::now(), None, "203.0.113.1:80".parse().unwrap()).unwrap();
    let start = std::time::Instant::now();
    let mut allow = Some(allow);
    guest
        .wait(|stack, now| {
            let connected = stack.tcp(now, handle).unwrap().state() == lightstack::TcpState::Established;
            if now - start > Duration::from_millis(200)
                && let Some(allow) = allow.take()
            {
                assert!(!connected);
                allow.send(()).unwrap();
            }
            connected.then_some(())
        })
        .unwrap();
    assert!(server.accept().is_ok());
}

#[test]
fn a_server_that_ends_first() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut guest = guest(server.local_addr().unwrap());
    let thread = std::thread::spawn(move || {
        let (mut stream, _) = server.accept().unwrap();
        stream.write_all(b"bye").unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).unwrap();
        received
    });
    let connection = guest.connect("203.0.113.1:80".parse().unwrap()).unwrap();
    assert_eq!(guest.exchange(connection, &data(100_000)).unwrap(), b"bye");
    // What was sent after the end of the other direction arrives as well.
    let received = guest.wait(|_, _| thread.is_finished().then_some(())).map(|_| thread.join().unwrap());
    assert!(received.unwrap() == data(100_000));
}

#[test]
fn datagrams() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut guest = guest(server.local_addr().unwrap());
    std::thread::spawn(move || {
        let mut buf = [0; 65_535];
        while let Ok((n, from)) = server.recv_from(&mut buf) {
            server.send_to(&buf[..n], from).unwrap();
        }
    });
    let socket = guest.stack.bind_udp(0, None).unwrap();
    // More is too much for macOS, unless it is told otherwise.
    for len in [0, 1, 1000, 9000] {
        for to in ["203.0.113.1:53", "[2001:db8:77::1]:53"] {
            assert_eq!(guest.ask(socket, to.parse().unwrap(), &data(len)).unwrap(), data(len));
        }
    }
}
