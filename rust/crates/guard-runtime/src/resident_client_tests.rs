use super::*;
use std::io::{self, Read, Write};

#[derive(Default)]
struct TestStream {
    eof: bool,
    read_error: Option<io::ErrorKind>,
    write_error: Option<io::ErrorKind>,
    flush_error: Option<io::ErrorKind>,
    partial_write: bool,
}

impl TestStream {
    fn eof() -> Self {
        Self {
            eof: true,
            ..Self::default()
        }
    }

    fn read_error(kind: io::ErrorKind) -> Self {
        Self {
            read_error: Some(kind),
            ..Self::default()
        }
    }

    fn write_error(kind: io::ErrorKind) -> Self {
        Self {
            write_error: Some(kind),
            ..Self::default()
        }
    }

    fn partial_write_error(kind: io::ErrorKind) -> Self {
        Self {
            partial_write: true,
            ..Self::write_error(kind)
        }
    }

    fn flush_error(kind: io::ErrorKind) -> Self {
        Self {
            flush_error: Some(kind),
            ..Self::default()
        }
    }
}

impl Read for TestStream {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        if self.eof {
            return Ok(0);
        }
        self.read_error
            .map_or(Ok(0), |kind| Err(io::Error::from(kind)))
    }
}

impl Write for TestStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.partial_write {
            self.partial_write = false;
            return Ok(1.min(buffer.len()));
        }
        self.write_error
            .map_or(Ok(buffer.len()), |kind| Err(io::Error::from(kind)))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_error
            .map_or(Ok(()), |kind| Err(io::Error::from(kind)))
    }
}

impl crate::ResidentStream for TestStream {
    fn set_resident_read_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    fn set_resident_write_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    fn set_resident_nonblocking(&self, _nonblocking: bool) -> io::Result<()> {
        Ok(())
    }

    fn try_read_available(&mut self, _output: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
}

#[test]
fn auth_window_keeps_hook_budgets_and_scales_long_budgets() {
    assert_eq!(
        auth_window(Duration::from_millis(100)),
        Duration::from_millis(100)
    );
    assert_eq!(auth_window(Duration::from_millis(750)), AUTH_TIMEOUT);
    assert_eq!(auth_window(Duration::from_secs(1)), AUTH_TIMEOUT);
    assert_eq!(auth_window(Duration::from_secs(4)), Duration::from_secs(1));
    assert_eq!(auth_window(Duration::from_secs(9)), Duration::from_secs(2));
    assert_eq!(auth_window(Duration::from_secs(60)), Duration::from_secs(2));
}

#[test]
fn rejects_non_loopback_tcp_endpoint() {
    let error = match connect_loopback_with_digest(
        "192.0.2.1:80",
        Duration::from_millis(1),
        &ExpectedProcessIdentity {
            process_id: 1,
            start_marker: "",
            runtime: ExpectedRuntime::Package,
        },
    ) {
        Ok(_) => panic!("non-loopback endpoint was accepted"),
        Err(error) => error,
    };
    assert_eq!(error, "native_client_endpoint_invalid");
}

#[cfg(unix)]
#[test]
fn rejects_response_bound_to_another_request() {
    use std::os::unix::net::UnixStream;
    use std::thread;

    let (mut client, mut server) = UnixStream::pair().unwrap();
    let expected_request_id = [1u8; FRAME_REQUEST_ID_BYTES];
    thread::spawn(move || {
        let response = b"{}";
        let mut header = Vec::new();
        header.extend_from_slice(RESPONSE_MAGIC);
        header.extend_from_slice(&[2u8; FRAME_REQUEST_ID_BYTES]);
        header.extend_from_slice(&Sha256::digest(response));
        header.extend_from_slice(&(response.len() as u32).to_be_bytes());
        server.write_all(&header).unwrap();
        server.write_all(response).unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    let error = read_response(&mut client, &expected_request_id, deadline).unwrap_err();
    assert_eq!(error.code, "native_client_response_binding_failed");
    assert!(!error.retryable_teardown);
}
#[cfg(unix)]
#[test]
fn committed_response_drains_and_validates_a_closed_peers_reply() {
    use std::os::unix::net::UnixStream;

    let request_id = [3u8; FRAME_REQUEST_ID_BYTES];
    let response = b"{}";
    let digest: [u8; FRAME_DIGEST_BYTES] = Sha256::digest(response).into();
    for (digest, valid) in [(digest, true), ([0; FRAME_DIGEST_BYTES], false)] {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let mut header = Vec::new();
        header.extend_from_slice(RESPONSE_MAGIC);
        header.extend_from_slice(&request_id);
        header.extend_from_slice(&digest);
        header.extend_from_slice(&(response.len() as u32).to_be_bytes());
        server.write_all(&header).unwrap();
        server.write_all(response).unwrap();
        drop(server);

        let deadline = Instant::now() + Duration::from_secs(2);
        let result = read_committed_response(&mut client, &request_id, deadline);
        if valid {
            assert_eq!(result.unwrap(), response);
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.code, "native_client_response_digest_mismatch");
            assert!(!error.retryable_teardown);
            assert!(error.request_may_have_arrived);
        }
    }
}

#[test]
fn response_teardown_after_flushed_request_is_never_retryable() {
    use std::io::{self, Read, Write};

    struct ResponseTeardownSocket {
        wrote_request: bool,
        flushed_request: bool,
    }

    impl Read for ResponseTeardownSocket {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            assert!(self.wrote_request);
            assert!(self.flushed_request);
            Err(io::Error::from(io::ErrorKind::ConnectionReset))
        }
    }

    impl Write for ResponseTeardownSocket {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.wrote_request = true;
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushed_request = true;
            Ok(())
        }
    }

    impl crate::ResidentStream for ResponseTeardownSocket {
        fn set_resident_read_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
            Ok(())
        }

        fn set_resident_write_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
            Ok(())
        }

        fn set_resident_nonblocking(&self, _nonblocking: bool) -> io::Result<()> {
            Ok(())
        }

        fn try_read_available(&mut self, _output: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    let mut client = ResponseTeardownSocket {
        wrote_request: false,
        flushed_request: false,
    };
    let request_id = write_request(
        &mut client,
        &[0u8; crate::AUTH_TOKEN_BYTES],
        &[0u8; AUTH_NONCE_BYTES],
        b"{}",
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let error = read_committed_response(&mut client, &request_id, deadline).unwrap_err();
    assert_eq!(error.code, "native_client_frame_read_failed");
    assert!(!error.retryable_teardown);
    assert!(error.request_may_have_arrived);
}

#[cfg(unix)]
#[test]
fn closed_socket_during_auth_nonce_write_carries_teardown_evidence() {
    use std::io::{self, Read, Write};

    struct ClosedSocket;

    impl Read for ClosedSocket {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            unreachable!("the nonce write must fail before reading");
        }
    }

    impl Write for ClosedSocket {
        fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl crate::ResidentStream for ClosedSocket {
        fn set_resident_read_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
            Ok(())
        }

        fn set_resident_write_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
            Ok(())
        }

        fn set_resident_nonblocking(&self, _nonblocking: bool) -> io::Result<()> {
            Ok(())
        }

        fn try_read_available(&mut self, _output: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    let mut client = ClosedSocket;
    let error = authenticate(
        &mut client,
        &[0u8; crate::AUTH_TOKEN_BYTES],
        Duration::from_millis(100),
    )
    .unwrap_err();
    assert_eq!(error.code, "native_client_auth_nonce_failed");
    assert!(error.retryable_teardown);
    assert!(!error.request_may_have_arrived);

    let token = [0; crate::AUTH_TOKEN_BYTES];
    let nonce = [0; AUTH_NONCE_BYTES];
    let invalid_request = write_request(&mut client, &token, &nonce, b"").unwrap_err();
    assert!(!invalid_request.request_may_have_arrived);
    let interrupted_write = write_request(&mut client, &token, &nonce, b"{}").unwrap_err();
    assert_eq!(interrupted_write.code, "native_client_frame_write_failed");
    assert!(interrupted_write.request_may_have_arrived);
    assert!(!interrupted_write.retryable_teardown);
}

#[cfg(unix)]
#[test]
fn truncated_server_proof_is_never_retryable() {
    use std::io::{self, Read, Write};

    struct TruncatedProofSocket;

    impl Read for TruncatedProofSocket {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for TruncatedProofSocket {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl crate::ResidentStream for TruncatedProofSocket {
        fn set_resident_read_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
            Ok(())
        }

        fn set_resident_write_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
            Ok(())
        }

        fn set_resident_nonblocking(&self, _nonblocking: bool) -> io::Result<()> {
            Ok(())
        }

        fn try_read_available(&mut self, _output: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    let mut client = TruncatedProofSocket;
    let error = authenticate(
        &mut client,
        &[0u8; crate::AUTH_TOKEN_BYTES],
        Duration::from_millis(100),
    )
    .unwrap_err();
    assert_eq!(error.code, "native_client_frame_read_failed");
    assert!(!error.retryable_teardown);
}

#[test]
fn response_eof_and_reset_are_never_retryable() {
    for mut client in [
        TestStream::eof(),
        TestStream::read_error(io::ErrorKind::ConnectionReset),
    ] {
        let deadline = Instant::now() + Duration::from_secs(2);
        let error =
            read_response(&mut client, &[0u8; FRAME_REQUEST_ID_BYTES], deadline).unwrap_err();
        assert_eq!(error.code, "native_client_frame_read_failed");
        assert!(!error.retryable_teardown);
    }
}

#[cfg(unix)]
#[test]
fn committed_response_header_and_body_share_the_deadline() {
    use std::os::unix::net::UnixStream;
    use std::thread;

    let (mut client, mut server) = UnixStream::pair().unwrap();
    let request_id = [6u8; FRAME_REQUEST_ID_BYTES];
    let body = b"{}";
    let mut header = Vec::new();
    header.extend_from_slice(RESPONSE_MAGIC);
    header.extend_from_slice(&request_id);
    header.extend_from_slice(&Sha256::digest(body));
    header.extend_from_slice(&(body.len() as u32).to_be_bytes());

    let budget = Duration::from_millis(100);
    client.set_read_timeout(Some(budget)).unwrap();
    let deadline = Instant::now() + budget;
    let peer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(65));
        server.write_all(&header).unwrap();
        thread::sleep(Duration::from_millis(65));
        server.write_all(body).unwrap();
    });
    let error = read_committed_response(&mut client, &request_id, deadline).unwrap_err();
    assert_eq!(error.code, "native_client_frame_read_failed");
    assert!(!error.retryable_teardown);
    peer.join().unwrap();
}

#[test]
fn partial_or_flush_request_write_is_never_retryable() {
    for mut client in [
        TestStream::partial_write_error(io::ErrorKind::BrokenPipe),
        TestStream::flush_error(io::ErrorKind::ConnectionReset),
    ] {
        let error = write_request(
            &mut client,
            &[0u8; crate::AUTH_TOKEN_BYTES],
            &[0u8; AUTH_NONCE_BYTES],
            b"{}",
        )
        .unwrap_err();
        assert_eq!(error.code, "native_client_frame_write_failed");
        assert!(!error.retryable_teardown);
    }
}

#[test]
fn rejected_server_proof_never_receives_client_proof_or_request_payload() {
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut nonce = [0u8; AUTH_NONCE_BYTES];
        stream.read_exact(&mut nonce).unwrap();
        stream.write_all(&[0u8; AUTH_PROOF_BYTES]).unwrap();
        let mut post_nonce = Vec::new();
        stream.read_to_end(&mut post_nonce).unwrap();
        post_nonce
    });
    let mut client = TcpStream::connect(address).unwrap();
    let error = authenticate(
        &mut client,
        &[7u8; crate::AUTH_TOKEN_BYTES],
        Duration::from_secs(1),
    )
    .unwrap_err();
    assert_eq!(error.code, "native_client_auth_rejected");
    assert!(!error.retryable_teardown);
    drop(client);
    assert!(peer.join().unwrap().is_empty());
}

#[test]
fn resident_proofs_are_role_bound_and_match_fixed_hmac_vectors() {
    let token = [7u8; crate::AUTH_TOKEN_BYTES];
    let nonce = [11u8; AUTH_NONCE_BYTES];
    let server = hmac_sha256(&token, SERVER_PROOF_LABEL, &nonce);
    let client = hmac_sha256(&token, CLIENT_PROOF_LABEL, &nonce);
    assert_ne!(server, client);
    assert_eq!(
        hex::encode(server),
        "31fb45d43ad5910eb2988dacbaa675809cf398dead1ac909b41c1b05f73d6ca2"
    );
    assert_eq!(
        hex::encode(client),
        "7eee66422a1717a1650543cdd98cf98847fe78bb45611c4f4fd1b4086aa7742d"
    );
}

struct DripStream {
    delay: Duration,
}

impl Read for DripStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        std::thread::sleep(self.delay);
        buffer[0] = 0;
        Ok(1)
    }
}

impl Write for DripStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl crate::ResidentStream for DripStream {
    fn set_resident_read_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    fn set_resident_write_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    fn set_resident_nonblocking(&self, _nonblocking: bool) -> io::Result<()> {
        Ok(())
    }

    fn try_read_available(&mut self, _output: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
}

#[test]
fn dripped_server_proof_cannot_outlast_the_handshake_window() {
    let mut stream = DripStream {
        delay: Duration::from_millis(30),
    };
    let started = std::time::Instant::now();
    let error = authenticate(&mut stream, b"token", Duration::from_millis(400))
        .expect_err("a proof dripped past the window must fail closed");
    assert_eq!(error.code, "native_client_frame_read_failed");
    assert!(!error.retryable_teardown);
    assert!(started.elapsed() < Duration::from_millis(600));
}

/// An owner-only directory for one endpoint case.
///
/// The name stays short: a unix socket path has to fit `sun_path`, and the
/// per-user temporary directory already spends most of that budget on macOS.
#[cfg(unix)]
fn endpoint_fixture() -> std::path::PathBuf {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    // `sun_path` holds 104 bytes on macOS, and the endpoints built on top of
    // this directory add a separator and a name. `temp_dir` reads `TMPDIR`,
    // which a caller may have pointed somewhere long; a directory no socket
    // can be bound inside would fail these cases at `bind` rather than on what
    // they are about, so fall back to a short base when it does not fit.
    const BUDGET: usize = 90;

    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).unwrap();
    let name = format!("cl-{}", hex::encode(nonce));
    let mut base = std::env::temp_dir();
    if base.as_os_str().len() + 1 + name.len() > BUDGET {
        base = std::path::PathBuf::from("/tmp");
    }
    let path = base.join(name);
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

/// An identity naming this process, which is running the expected runtime.
#[cfg(unix)]
fn own_identity(start_marker: &str) -> ExpectedProcessIdentity<'_> {
    ExpectedProcessIdentity {
        process_id: std::process::id(),
        start_marker,
        runtime: ExpectedRuntime::Package,
    }
}

#[cfg(unix)]
#[test]
fn an_absent_unix_socket_is_a_connect_failure() {
    let marker = crate::resident_state::process_start_marker(std::process::id()).unwrap();
    let directory = endpoint_fixture();
    let endpoint = directory.join("s");
    let error = connect_unix_with_digest(
        endpoint.to_str().unwrap(),
        Duration::from_millis(250),
        &own_identity(&marker),
    )
    .err();
    std::fs::remove_dir_all(&directory).unwrap();
    assert_eq!(error.as_deref(), Some("native_client_connect_failed"));
}

#[cfg(unix)]
#[test]
fn a_unix_endpoint_replaced_by_a_regular_file_is_a_connect_failure() {
    let marker = crate::resident_state::process_start_marker(std::process::id()).unwrap();
    let directory = endpoint_fixture();
    let endpoint = directory.join("s");
    // What a resident leaves behind when its socket is swapped for a file: the
    // path exists, so only the connect itself can refuse it.
    std::fs::write(&endpoint, b"not a socket").unwrap();
    let error = connect_unix_with_digest(
        endpoint.to_str().unwrap(),
        Duration::from_millis(250),
        &own_identity(&marker),
    )
    .err();
    std::fs::remove_dir_all(&directory).unwrap();
    assert_eq!(error.as_deref(), Some("native_client_connect_failed"));
}

#[cfg(unix)]
#[test]
fn a_unix_endpoint_longer_than_the_address_is_invalid() {
    let marker = crate::resident_state::process_start_marker(std::process::id()).unwrap();
    let directory = endpoint_fixture();
    // `sun_path` holds 104 bytes on macOS and 108 on Linux; no state can name
    // a socket this long, and the address must be refused before any syscall.
    let endpoint = directory.join("s".repeat(256));
    let error = connect_unix_with_digest(
        endpoint.to_str().unwrap(),
        Duration::from_millis(250),
        &own_identity(&marker),
    )
    .err();
    std::fs::remove_dir_all(&directory).unwrap();
    assert_eq!(error.as_deref(), Some("native_client_endpoint_invalid"));
}

#[cfg(unix)]
#[test]
fn a_resident_whose_start_marker_moved_is_refused_before_the_socket_is_touched() {
    use std::os::unix::net::UnixListener;

    let directory = endpoint_fixture();
    let endpoint = directory.join("s");
    let listener = UnixListener::bind(&endpoint).unwrap();
    listener.set_nonblocking(true).unwrap();
    let error = connect_unix_with_digest(
        endpoint.to_str().unwrap(),
        Duration::from_millis(250),
        &ExpectedProcessIdentity {
            process_id: std::process::id(),
            start_marker: "stale-process-marker",
            runtime: ExpectedRuntime::Package,
        },
    )
    .err();
    // A pid that was reused points at a live socket, so the refusal has to
    // come before the connect, not from a failure to reach the peer.
    let accepted = listener.accept().is_ok();
    drop(listener);
    std::fs::remove_dir_all(&directory).unwrap();
    assert_eq!(
        error.as_deref(),
        Some("native_resident_process_identity_mismatch")
    );
    assert!(!accepted, "the client connected before owner validation");
}
