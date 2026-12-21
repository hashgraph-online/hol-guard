//! The broker's own time per request is recorded (GSR-T059): a duration in
//! microseconds on the connection's audit record, for a request that reached
//! its destination and for one that was refused, and never a name.

mod rig;

use std::io::{Read, Write};

use guard_egress_broker::{Config, Profile};
use rig::*;

#[test]
fn a_request_that_reached_its_destination_records_the_broker_own_time() {
    let rig = rig(Config::default());
    let session = rig.session(Profile::Strict, 4096);
    let (status, _, mut stream) = connect_to(&rig, &session, &format!("{PINNED}:443"));
    assert_eq!(status, 200);
    stream.write_all(b"opaque tls bytes").unwrap();
    let mut echoed = [0u8; 16];
    stream.read_exact(&mut echoed).unwrap();
    drop(stream);
    let event = rig.audit.wait_for("tunnel");
    let micros = event.setup_us.expect("a tunnel is timed");
    assert!(micros < 5_000_000, "{micros}");
    let line = serde_json::to_string(&event).unwrap();
    assert!(line.contains("\"setup_us\":"), "{line}");
}

#[test]
fn a_refused_request_records_the_broker_own_time() {
    let rig = rig(Config::default());
    let session = rig.session(Profile::Strict, 4096);
    let (status, _, _) = connect_to(&rig, &session, &format!("{UNKNOWN}:443"));
    assert_eq!(status, 403);
    let event = rig.audit.wait_for("deny");
    assert!(event.setup_us.is_some());
}

#[test]
fn a_connection_that_never_named_its_session_is_not_timed() {
    let rig = rig(Config::default());
    let mut stream = rig.connect();
    write!(
        stream,
        "CONNECT {PINNED}:443 HTTP/1.1\r\nHost: {PINNED}:443\r\n\r\n"
    )
    .unwrap();
    let (status, _, _) = read_response(&mut stream);
    assert_eq!(status, 407);
    let event = rig.audit.wait_for("deny");
    assert_eq!(event.setup_us, None);
}
