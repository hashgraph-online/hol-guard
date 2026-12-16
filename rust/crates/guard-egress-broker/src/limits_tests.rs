use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use super::{Budgeted, Deadline, Slot};

#[test]
fn a_pool_hands_out_at_most_its_cap_and_takes_places_back() {
    let counter = AtomicUsize::new(0);
    let first = Slot::take(&counter, 2).expect("first place");
    let second = Slot::take(&counter, 2).expect("second place");
    assert!(Slot::take(&counter, 2).is_none());
    drop(first);
    let third = Slot::take(&counter, 2).expect("a returned place");
    drop(second);
    drop(third);
    assert_eq!(counter.load(Ordering::SeqCst), 0);
}

#[test]
fn a_trickling_client_cannot_outlast_the_deadline() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let port = listener.local_addr().expect("address").port();
    let writer = thread::spawn(move || {
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
        for _ in 0..20 {
            if client.write_all(b"G").is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
    });
    let (server, _) = listener.accept().expect("accept");
    let started = Instant::now();
    let mut reader = Deadline::new(&server, Duration::from_millis(300), Duration::from_secs(5));
    let mut buffer = [0u8; 8];
    let failed = loop {
        match reader.read(&mut buffer) {
            Ok(0) => break false,
            Ok(_) => continue,
            Err(_) => break true,
        }
    };
    assert!(failed, "the deadline ends a head that never finishes");
    assert!(started.elapsed() < Duration::from_secs(1));
    drop(server);
    let _ = writer.join();
}

#[test]
fn a_trickling_peer_cannot_stretch_a_budgeted_exchange() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
    let tcp = TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
    let (mut peer, _) = listener.accept().expect("accept");
    thread::spawn(move || {
        // A byte every 40 ms: every single read makes progress.
        for _ in 0..100 {
            if peer.write_all(b"x").is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(40));
        }
    });
    let started = Instant::now();
    let mut budgeted = Budgeted::new(tcp, Duration::from_millis(200));
    let mut all = Vec::new();
    let error = budgeted.read_to_end(&mut all).expect_err("budget");
    assert!(matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ));
    assert!(started.elapsed() < Duration::from_millis(1500));
}
