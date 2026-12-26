use super::*;
use std::net::TcpListener;

/// A connected pair of loopback sockets.
fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (far, _) = listener.accept().unwrap();
    (near, far)
}

#[test]
fn a_quiet_direction_does_not_end_a_tunnel_the_other_still_uses() {
    let idle = Some(Duration::from_millis(300));
    let (box_client, box_side) = pair();
    let (upstream, mut server) = pair();
    box_side.set_read_timeout(idle).unwrap();
    upstream.set_read_timeout(idle).unwrap();
    let tunnel = thread::spawn(move || splice(box_side, upstream));
    // The box sends nothing; the host streams for well past the idle limit.
    let writer = thread::spawn(move || {
        for _ in 0..10 {
            server.write_all(&[b'x'; 64]).unwrap();
            thread::sleep(Duration::from_millis(100));
        }
        server.shutdown(Shutdown::Write).unwrap();
        server
    });
    let mut reader = box_client.try_clone().unwrap();
    let mut received = Vec::new();
    reader.read_to_end(&mut received).unwrap();
    assert_eq!(received.len(), 640);
    drop(writer.join().unwrap());
    // macOS answers `NotConnected` once the tunnel has already closed its
    // side; either way the tunnel ends.
    let _ = box_client.shutdown(Shutdown::Both);
    let (_, upstream_to_box) = tunnel.join().unwrap();
    assert_eq!(upstream_to_box, 640);
}

#[test]
fn a_tunnel_quiet_both_ways_ends() {
    let idle = Some(Duration::from_millis(200));
    let (_box_client, box_side) = pair();
    let (upstream, _server) = pair();
    box_side.set_read_timeout(idle).unwrap();
    upstream.set_read_timeout(idle).unwrap();
    let started = Instant::now();
    assert_eq!(splice(box_side, upstream), (0, 0));
    assert!(started.elapsed() < Duration::from_secs(5));
}
