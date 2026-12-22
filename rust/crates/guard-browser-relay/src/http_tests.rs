use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::http::fetch;

/// A fake browser that writes `answer`, then keeps the connection open until the test ends.
fn browser(answer: &'static [u8]) -> (TcpStream, String, mpsc::Sender<()>) {
    let listener = TcpListener::bind(("localhost", 0)).unwrap();
    let host = format!("localhost:{}", listener.local_addr().unwrap().port());
    let (done, wait) = mpsc::channel::<()>();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut head = [0_u8; 1024];
        let _ = stream.read(&mut head);
        stream.write_all(answer).unwrap();
        stream.flush().unwrap();
        let _ = wait.recv();
    });
    let stream = TcpStream::connect(&host).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    (stream, host, done)
}

#[test]
fn a_declared_length_is_read_without_waiting_for_close() {
    let (mut stream, host, done) =
        browser(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n{\"a\":1}");
    let body = fetch(&mut stream, &host, "/json/version").unwrap();
    assert_eq!(body, b"{\"a\":1}");
    drop(done);
}

#[test]
fn a_body_shorter_than_its_declared_length_is_refused() {
    let (mut stream, host, done) = browser(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{}");
    drop(done);
    let error = fetch(&mut stream, &host, "/json/version").unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}
