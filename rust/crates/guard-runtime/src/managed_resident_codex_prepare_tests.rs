use super::tests::{count_connections, private_live_root};
use super::*;

#[test]
fn lost_codex_prepare_reply_does_not_reach_another_resident() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    const PAYLOAD: &[u8] =
        br#"{"operation":"guard_store","request":{"method":"prepare_codex_live_decision"}}"#;
    let root = private_live_root("codex-prepare-reply-lost");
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
        let mut payload = [0; PAYLOAD.len()];
        stream.read_exact(&mut payload).unwrap();
        assert_eq!(payload.as_slice(), PAYLOAD);
    });
    let result = client_request_with_deadline(&root, PAYLOAD, deadline, &client_lease);
    stop.send(()).unwrap();
    worker.join().unwrap();
    let second_connections = second_worker.join().unwrap();
    drop(client_lease);
    std::fs::remove_dir_all(&root).unwrap();
    assert_eq!(result, Err("native_evidence_submission_uncertain".into()));
    assert_eq!(second_connections, 0);
}
