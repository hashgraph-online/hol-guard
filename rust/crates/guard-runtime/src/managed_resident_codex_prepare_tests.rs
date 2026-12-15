use super::tests::{count_connections, private_live_root};
use super::*;

#[test]
fn lost_codex_prepare_reply_does_not_reach_another_resident() {
    assert_lost_reply_stops_delivery("prepare_codex_live_decision", false);
}

#[test]
fn lost_codex_completion_reply_does_not_reach_another_owner() {
    assert_lost_reply_stops_delivery("complete_codex_live_review", true);
}

#[test]
fn lost_continuation_write_reply_does_not_reach_another_resident() {
    for kind in ["continuation_store_begin", "continuation_store_finalize"] {
        assert_lost_reply_stops_delivery(kind, false);
    }
}

fn assert_lost_reply_stops_delivery(method: &str, existing_only: bool) {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let request = if method.starts_with("continuation_") {
        serde_json::json!({"operation": "runner_authority", "request": {"kind": method}})
    } else {
        serde_json::json!({"operation": "guard_store", "request": {"method": method}})
    };
    let payload = serde_json::to_vec(&request).unwrap();
    let delivered = payload.clone();
    let root = private_live_root(method);
    let digest = runtime_digest().unwrap();
    let scope = state_scope(&root, &digest).unwrap();
    let first = TcpListener::bind("127.0.0.1:0").unwrap();
    let second = TcpListener::bind("127.0.0.1:0").unwrap();
    let token = [21; crate::AUTH_TOKEN_BYTES];
    let publish = |listener: &TcpListener, generation| {
        crate::resident_state::publish_state(
            &scope,
            generation,
            std::process::id(),
            &digest,
            "loopback",
            listener.local_addr().unwrap().to_string(),
            &token,
        )
        .unwrap()
    };
    let first_state = publish(&first, 1);
    publish(&second, 2);
    let (stop, wait_stop) = std::sync::mpsc::channel();
    let second_worker = count_connections(second, wait_stop);
    let client_lease = lease::acquire(&root).unwrap();
    client_lease.keep_warm(lease::WarmResident {
        scope,
        state: first_state,
    });
    first.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    let worker = thread::spawn(move || {
        let mut stream = loop {
            match first.accept() {
                Ok((stream, _)) => break stream,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("test listener failed: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let mut nonce = [0; crate::AUTH_NONCE_BYTES];
        stream.read_exact(&mut nonce).unwrap();
        stream
            .write_all(&crate::hmac_sha256(
                &token,
                crate::SERVER_PROOF_LABEL,
                &nonce,
            ))
            .unwrap();
        let mut header = [0; crate::AUTH_PROOF_BYTES + crate::FRAME_HEADER_BYTES];
        stream.read_exact(&mut header).unwrap();
        let mut received = vec![0; delivered.len()];
        stream.read_exact(&mut received).unwrap();
        assert_eq!(received, delivered);
    });
    let result = if existing_only {
        super::delivery::try_home_states(&root, &payload, deadline, &digest, &client_lease, true)
    } else {
        client_request_with_deadline(&root, &payload, deadline, &client_lease).map(Some)
    };
    stop.send(()).unwrap();
    worker.join().unwrap();
    let second_connections = second_worker.join().unwrap();
    drop(client_lease);
    std::fs::remove_dir_all(&root).unwrap();
    assert_eq!(result, Err("native_evidence_submission_uncertain".into()));
    assert_eq!(second_connections, 0);
}
