//! The container engine route as the box reaches it: a request the audit
//! cannot record never touches the engine, and an image create that carries
//! a body is held before the engine reads it.

#![cfg(unix)]

mod rig;

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use guard_egress_broker::container_lend::Engine;
use guard_egress_broker::{Config, Credentials, Profile};
use rig::*;

/// A stand-in engine that only counts the connections made to it.
fn counting_engine() -> (Engine, Arc<AtomicUsize>, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("dir");
    let socket = dir.path().join("engine.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let reached = Arc::new(AtomicUsize::new(0));
    let count = reached.clone();
    thread::spawn(move || {
        for mut connection in listener.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            // Read the request and answer it before closing, so the broker's
            // write never meets a closed peer.
            let mut buffer = [0u8; 4096];
            let _ = connection.read(&mut buffer);
            let _ = connection.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    });
    (Engine::new(socket, &[]).expect("engine"), reached, dir)
}

fn send(rig: &Rig, engine: Engine, request: &str, body: &[u8]) -> (u16, String) {
    let mut context = rig.context(Profile::Standard, &[]);
    context.credentials = Credentials::default().with_container(engine);
    let session = rig.session_with(context, 1 << 20);
    let mut stream = rig.connect();
    let head = format!(
        "{request} HTTP/1.1\r\nHost: engine\r\nProxy-Authorization: {}\r\nContent-Length: {}\r\n\r\n",
        authorization(&session),
        body.len()
    );
    stream.write_all(head.as_bytes()).expect("head");
    stream.write_all(body).expect("body");
    let (status, refusal, _) = read_response(&mut stream);
    (status, refusal)
}

#[test]
fn a_request_the_audit_cannot_record_never_reaches_the_engine() {
    let rig = rig(Config::default());
    rig.audit.1.store(true, Ordering::SeqCst);
    let (engine, reached, _dir) = counting_engine();
    let (status, refusal) = send(&rig, engine, "GET /v1.43/containers/json", b"");
    assert_eq!(
        (status, refusal.as_str()),
        (502, "broker_audit_unavailable")
    );
    thread::sleep(Duration::from_millis(100));
    assert_eq!(reached.load(Ordering::SeqCst), 0);
}

#[test]
fn an_image_create_with_a_form_body_is_held_before_the_engine() {
    let rig = rig(Config::default());
    let (engine, reached, _dir) = counting_engine();
    let (status, _) = send(
        &rig,
        engine,
        "POST /v1.43/images/create?fromImage=app",
        b"fromImage=registry.example.test/app",
    );
    assert_eq!(status, 403);
    thread::sleep(Duration::from_millis(100));
    assert_eq!(reached.load(Ordering::SeqCst), 0);
    // The refusal is timed like any other request.
    assert!(rig.audit.wait_for("deny").setup_us.is_some());
}

#[test]
fn a_container_request_records_the_broker_own_time() {
    let rig = rig(Config::default());
    let (engine, reached, _dir) = counting_engine();
    let _ = send(&rig, engine, "GET /v1.43/containers/json", b"");
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    let event = rig.audit.wait_for("credential");
    let micros = event.setup_us.expect("a container request is timed");
    assert!(micros < 5_000_000, "{micros}");
}
