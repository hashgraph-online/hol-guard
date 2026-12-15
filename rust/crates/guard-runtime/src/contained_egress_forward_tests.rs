use super::*;

fn words(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

/// A loopback server that answers each connection with what it read,
/// upper-cased, then closes.
fn shouting_server() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut buffer = [0u8; 64];
            let read = stream.read(&mut buffer).unwrap_or(0);
            let _ = stream.write_all(&buffer[..read].to_ascii_uppercase());
        }
    });
    port
}

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
fn only_a_complete_forward_request_parses() {
    let parsed = parse(&words(&[
        VERB,
        "48123",
        "/r/egress.sock",
        "--",
        "npm",
        "ci",
    ]))
    .unwrap();
    assert_eq!(parsed.0, 48123);
    assert_eq!(parsed.1, PathBuf::from("/r/egress.sock"));
    assert_eq!(parsed.2, words(&["npm", "ci"]));
    for bad in [
        words(&[VERB, "48123", "/r/egress.sock", "--"]),
        words(&[VERB, "0", "/r/egress.sock", "--", "npm"]),
        words(&[VERB, "48123", "egress.sock", "--", "npm"]),
        words(&[VERB, "48123", "/r/egress.sock", "npm"]),
        words(&["other", "48123", "/r/egress.sock", "--", "npm"]),
    ] {
        assert!(parse(&bad).is_none(), "{bad:?}");
    }
    assert!(is_command(&words(&[VERB])));
    assert!(!is_command(&words(&["contained-workspace-sink"])));
}

#[test]
fn both_relays_carry_a_connection_to_the_broker_port() {
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join(SOCKET_NAME);
    let broker = shouting_server();
    serve_host(&socket, broker).unwrap();
    // The host side alone.
    let mut direct = UnixStream::connect(&socket).unwrap();
    direct.write_all(b"ping").unwrap();
    direct.shutdown(Shutdown::Write).unwrap();
    let mut reply = String::new();
    direct.read_to_string(&mut reply).unwrap();
    assert_eq!(reply, "PING");
    // Through the box side as well.
    let port = free_port();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
    let path = socket.clone();
    spawn_relay(listener, move || UnixStream::connect(&path)).unwrap();
    let mut boxed = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    boxed.write_all(b"through").unwrap();
    boxed.shutdown(Shutdown::Write).unwrap();
    let mut reply = String::new();
    boxed.read_to_string(&mut reply).unwrap();
    assert_eq!(reply, "THROUGH");
}

#[test]
fn the_socket_is_owner_only_and_never_replaces_a_file() {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join(SOCKET_NAME);
    serve_host(&socket, free_port()).unwrap();
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(serve_host(&socket, free_port()).is_err());
}

#[test]
fn a_broker_that_is_down_is_a_closed_connection() {
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join(SOCKET_NAME);
    serve_host(&socket, free_port()).unwrap();
    let mut stream = UnixStream::connect(&socket).unwrap();
    let _ = stream.write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n");
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    assert!(reply.is_empty());
}

#[test]
fn the_command_exit_status_passes_through() {
    assert_eq!(run(&words(&["/bin/sh", "-c", "exit 7"])), 7);
    assert_eq!(run(&words(&["/bin/sh", "-c", "kill -TERM $$"])), 143);
    assert_eq!(
        run(&words(&["/nonexistent/guard-egress-test"])),
        START_FAILED
    );
}
