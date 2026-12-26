use super::*;
#[cfg(unix)]
use crate::container_owner::{inspect, owns_all_as};
use crate::container_owner::{labelled, owns_all, parse_answer};
use crate::container_policy::SESSION_LABEL;
use crate::request::parse_head;

fn head(text: &str) -> Head {
    parse_head(text.as_bytes()).expect("head")
}

#[test]
fn only_a_root_itself_is_mounted_unasked() {
    let root = tempfile::tempdir().expect("root");
    let outside = tempfile::tempdir().expect("outside");
    std::fs::create_dir(root.path().join("src")).expect("src");
    let socket = outside.path().join("engine.sock");
    let engine = Engine::new(socket, &[root.path().to_path_buf()]).expect("engine");
    let resolved = root.path().canonicalize().expect("resolved");
    assert!(engine.inside(root.path().to_str().unwrap()));
    assert!(engine.inside(resolved.to_str().unwrap()));
    let ended = format!("{}{}", resolved.display(), std::path::MAIN_SEPARATOR);
    assert!(engine.inside(&ended));
    // Below a root, the box could swap a directory for a link to the host
    // between the broker's check and the engine's mount.
    assert!(!engine.inside(resolved.join("src").to_str().unwrap()));
    assert!(!engine.inside(resolved.join("not-yet/made").to_str().unwrap()));
    assert!(!engine.inside(outside.path().to_str().unwrap()));
    let climbing = format!("{}/src/..", resolved.display());
    assert!(!engine.inside(&climbing));
    assert!(!engine.inside("relative/path"));
    #[cfg(unix)]
    {
        let link = root.path().join("escape");
        std::os::unix::fs::symlink(outside.path(), &link).expect("link");
        assert!(!engine.inside(link.to_str().unwrap()));
        let to_root = outside.path().join("to-root");
        std::os::unix::fs::symlink(&resolved, &to_root).expect("link");
        assert!(!engine.inside(to_root.to_str().unwrap()));
    }
}

#[test]
fn an_engine_needs_an_absolute_socket() {
    assert!(Engine::new(PathBuf::from("engine.sock"), &[]).is_none());
}

#[test]
fn the_engine_gets_a_rebuilt_request_without_proxy_headers() {
    let request = head(
        "POST /v1.43/containers/create HTTP/1.1\r\nHost: 127.0.0.1:9\r\nProxy-Authorization: Basic c2VjcmV0\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n",
    );
    let sent = String::from_utf8(rebuilt(&request, b"{}", false)).expect("text");
    assert!(sent.starts_with("POST /v1.43/containers/create HTTP/1.1\r\nHost: docker\r\n"));
    assert!(!sent.to_ascii_lowercase().contains("proxy-authorization"));
    assert!(sent.contains("Content-Length: 2\r\n"));
    assert!(sent.contains("Connection: close\r\n"));
    assert!(sent.ends_with("\r\n\r\n{}"));
}

#[test]
fn an_attach_keeps_its_upgrade() {
    let request = head(
        "POST /containers/abc/attach?stream=1 HTTP/1.1\r\nHost: docker\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n",
    );
    assert!(wants_upgrade(&request));
    let sent = String::from_utf8(rebuilt(&request, b"", true)).expect("text");
    assert!(sent.contains("Connection: Upgrade\r\nUpgrade: tcp\r\n"));
    assert!(!sent.contains("Connection: close"));
    let plain = head("GET /_ping HTTP/1.1\r\nHost: docker\r\n\r\n");
    assert!(!wants_upgrade(&plain));
}

#[test]
fn only_an_attach_or_an_exec_start_takes_over_the_connection() {
    assert!(upgradable("/v1.43/containers/abc/attach?stream=1"));
    assert!(upgradable("/v1.43/exec/def/start"));
    assert!(!upgradable("/_ping"));
    assert!(!upgradable("/v1.43/containers/create"));
    assert!(switching(b"HTTP/1.1 101 UPGRADED\r\nUpgrade: tcp\r\n\r\n"));
    assert!(!switching(b"HTTP/1.1 200 OK\r\n\r\n"));
    assert!(!switching(b"HTTP/1.1 101 UPGRADED\r\n"));
}

#[test]
fn ownership_reads_the_session_label() {
    let container = serde_json::json!({"Config": {"Labels": {SESSION_LABEL: "s-1"}}});
    assert!(labelled(Kind::Container, &container, "s-1"));
    assert!(!labelled(Kind::Container, &container, "s-2"));
    let volume = serde_json::json!({"Labels": {SESSION_LABEL: "s-1"}});
    assert!(labelled(Kind::Volume, &volume, "s-1"));
    assert!(!labelled(
        Kind::Network,
        &serde_json::json!({"Labels": null}),
        "s-1"
    ));
    assert!(!labelled(Kind::Container, &volume, "s-1"));
}

#[test]
fn engine_answers_parse_to_status_and_body() {
    let answer =
        b"HTTP/1.0 404 Not Found\r\nContent-Type: application/json\r\n\r\n{\"message\":\"no\"}";
    let (status, body) = parse_answer(answer).expect("answer");
    assert_eq!(status, 404);
    assert_eq!(body, b"{\"message\":\"no\"}");
    assert!(parse_answer(b"HTTP/1.0 200").is_none());
}

/// A stand-in engine that answers each connection in turn and returns the
/// requests it read.
#[cfg(unix)]
fn fake_engine(
    answers: Vec<&'static [u8]>,
) -> (
    Engine,
    std::thread::JoinHandle<Vec<String>>,
    tempfile::TempDir,
) {
    use std::os::unix::net::UnixListener;
    let dir = tempfile::tempdir().expect("dir");
    let socket = dir.path().join("engine.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let engine = Engine::new(socket, &[]).expect("engine");
    let served = std::thread::spawn(move || {
        // A check that skips its lookups must fail the test, not hang it:
        // the engine stops waiting at the deadline and returns what it saw.
        listener.set_nonblocking(true).expect("nonblocking");
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut seen = Vec::new();
        for answer in answers {
            let connection = loop {
                match listener.accept() {
                    Ok((connection, _)) => break Some(connection),
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < until =>
                    {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break None,
                }
            };
            let Some(mut connection) = connection else {
                break;
            };
            connection.set_nonblocking(false).expect("blocking");
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") && connection.read(&mut byte).unwrap_or(0) == 1 {
                request.push(byte[0]);
            }
            let text = String::from_utf8_lossy(&request).into_owned();
            let length = text
                .lines()
                .find_map(|line| line.strip_prefix("Content-Length: "))
                .and_then(|value| value.trim().parse().ok())
                .unwrap_or(0);
            let mut body = vec![0u8; length];
            connection.read_exact(&mut body).expect("body");
            seen.push(text + &String::from_utf8_lossy(&body));
            connection.write_all(answer).expect("answer");
        }
        seen
    });
    (engine, served, dir)
}

#[cfg(unix)]
#[test]
fn a_missing_volume_is_made_with_the_label_and_a_foreign_one_is_refused() {
    let (engine, served, _dir) = fake_engine(vec![
        b"HTTP/1.0 404 Not Found\r\n\r\n{}",
        b"HTTP/1.0 201 Created\r\n\r\n{\"Labels\":{\"org.hol.guard.session\":\"s-1\"}}",
        b"HTTP/1.0 200 OK\r\n\r\n{\"Labels\":{\"org.hol.guard.session\":\"other\"}}",
        // Another session made the name between the lookup and the create.
        b"HTTP/1.0 404 Not Found\r\n\r\n{}",
        b"HTTP/1.0 201 Created\r\n\r\n{\"Labels\":{\"org.hol.guard.session\":\"other\"}}",
    ]);
    let volume = |name: &str| vec![(Kind::Volume, name.to_owned())];
    // The same volume named twice is asked about once.
    let twice = [volume("cache"), volume("cache")].concat();
    assert!(owns_all(&engine, &twice, "s-1", true));
    assert!(!owns_all(&engine, &volume("shared"), "s-1", true));
    assert!(!owns_all(&engine, &volume("raced"), "s-1", true));
    let seen = served.join().expect("engine thread");
    assert_eq!(seen.len(), 5);
    assert!(seen[0].starts_with("GET /volumes/cache HTTP/1.0"));
    assert!(seen[1].starts_with("POST /volumes/create HTTP/1.0"));
    assert!(seen[1].contains(r#""org.hol.guard.session":"s-1""#));
    assert!(seen[2].starts_with("GET /volumes/shared HTTP/1.0"));
}

#[cfg(unix)]
#[test]
fn a_held_create_takes_back_the_volumes_it_made() {
    let (engine, served, _dir) = fake_engine(vec![
        b"HTTP/1.0 404 Not Found\r\n\r\n{}",
        b"HTTP/1.0 404 Not Found\r\n\r\n{}",
        b"HTTP/1.0 201 Created\r\n\r\n{\"Labels\":{\"org.hol.guard.session\":\"s-1\",\"org.hol.guard.request\":\"r-1\"}}",
        // Another session made the second name after the lookup.
        b"HTTP/1.0 201 Created\r\n\r\n{\"Labels\":{\"org.hol.guard.session\":\"other\"}}",
        b"HTTP/1.0 204 No Content\r\n\r\n",
    ]);
    let owned = vec![
        (Kind::Volume, "first".to_owned()),
        (Kind::Volume, "second".to_owned()),
    ];
    assert!(!owns_all_as(&engine, &owned, "s-1", true, "r-1"));
    let seen = served.join().expect("engine thread");
    assert_eq!(seen.len(), 5);
    assert!(seen[2].contains(r#""org.hol.guard.request":"r-1""#));
    assert!(seen[4].starts_with("DELETE /volumes/first HTTP/1.0"));
}

#[cfg(unix)]
#[test]
fn a_held_create_leaves_a_volume_another_request_made() {
    let (engine, served, _dir) = fake_engine(vec![
        b"HTTP/1.0 404 Not Found\r\n\r\n{}",
        b"HTTP/1.0 404 Not Found\r\n\r\n{}",
        // Another request of the session made and filled the first name
        // after the lookup; the engine answers with that volume.
        b"HTTP/1.0 201 Created\r\n\r\n{\"Labels\":{\"org.hol.guard.session\":\"s-1\",\"org.hol.guard.request\":\"r-0\"}}",
        b"HTTP/1.0 201 Created\r\n\r\n{\"Labels\":{\"org.hol.guard.session\":\"other\"}}",
    ]);
    let owned = vec![
        (Kind::Volume, "first".to_owned()),
        (Kind::Volume, "second".to_owned()),
    ];
    assert!(!owns_all_as(&engine, &owned, "s-1", true, "r-1"));
    let seen = served.join().expect("engine thread");
    assert_eq!(seen.len(), 4);
    assert!(seen.iter().all(|request| !request.starts_with("DELETE")));
}

#[cfg(unix)]
#[test]
fn a_check_that_makes_nothing_leaves_a_missing_volume_missing() {
    let (engine, served, _dir) = fake_engine(vec![
        b"HTTP/1.0 404 Not Found\r\n\r\n{}",
        b"HTTP/1.0 404 Not Found\r\n\r\n{}",
        b"HTTP/1.0 200 OK\r\n\r\n{\"Labels\":{\"org.hol.guard.session\":\"other\"}}",
    ]);
    // A delete only looks.
    assert!(inspect(&engine, Kind::Volume, "gone", "s-1").is_none());
    // A create that names another's network makes none of its volumes.
    let owned = vec![
        (Kind::Volume, "fresh".to_owned()),
        (Kind::Network, "theirs".to_owned()),
    ];
    assert!(!owns_all(&engine, &owned, "s-1", true));
    let seen = served.join().expect("engine thread");
    assert_eq!(seen.len(), 3);
    assert!(seen.iter().all(|request| request.starts_with("GET ")));
}

#[test]
fn a_request_naming_too_many_objects_is_not_checked_one_by_one() {
    let dir = tempfile::tempdir().expect("dir");
    let engine = Engine::new(dir.path().join("engine.sock"), &[]).expect("engine");
    let owned: Vec<_> = (0..33).map(|n| (Kind::Volume, format!("v{n}"))).collect();
    assert!(!owns_all(&engine, &owned, "s-1", true));
}

#[cfg(unix)]
#[test]
fn an_exec_is_the_sessions_only_when_its_container_is() {
    let (engine, served, _dir) = fake_engine(vec![
        b"HTTP/1.0 200 OK\r\n\r\n{\"ContainerID\":\"abc\"}",
        b"HTTP/1.0 200 OK\r\n\r\n{\"Config\":{\"Labels\":{\"org.hol.guard.session\":\"s-1\"}}}",
        b"HTTP/1.0 200 OK\r\n\r\n{\"ContainerID\":\"xyz\"}",
        b"HTTP/1.0 200 OK\r\n\r\n{\"Config\":{\"Labels\":{}}}",
    ]);
    assert!(inspect(&engine, Kind::Exec, "def", "s-1").is_some());
    assert!(inspect(&engine, Kind::Exec, "ghi", "s-1").is_none());
    let seen = served.join().expect("engine thread");
    assert!(seen[0].starts_with("GET /exec/def/json HTTP/1.0"));
    assert!(seen[1].starts_with("GET /containers/abc/json HTTP/1.0"));
    assert!(seen[3].starts_with("GET /containers/xyz/json HTTP/1.0"));
}

/// The box's end and the broker's end of one connection.
#[cfg(unix)]
fn box_connection() -> (TcpStream, TcpStream) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listen");
    let client = TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
    let (served, _) = listener.accept().expect("accept");
    (client, served)
}

#[cfg(unix)]
#[test]
fn nothing_more_reaches_the_engine_unless_it_accepted_the_upgrade() {
    let (mut client, served) = box_connection();
    let (upstream, mut engine) = EngineStream::pair().expect("pair");
    // The box asks for an upgrade, then writes a second request at once.
    client
        .write_all(b"POST /containers/create HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}")
        .expect("smuggled");
    engine
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        .expect("answer");
    engine.shutdown(Shutdown::Write).expect("close");
    relay(served, upstream, true, std::time::Duration::from_secs(5));
    let mut reached = Vec::new();
    engine.read_to_end(&mut reached).expect("engine read");
    assert!(reached.is_empty());
    let mut answer = Vec::new();
    client.read_to_end(&mut answer).expect("box read");
    assert!(answer.starts_with(b"HTTP/1.1 200 OK"));

    // After a 101 the box's bytes pass.
    let (mut client, served) = box_connection();
    let (upstream, mut engine) = EngineStream::pair().expect("pair");
    let engine_side = std::thread::spawn(move || {
        engine
            .write_all(b"HTTP/1.1 101 UPGRADED\r\nUpgrade: tcp\r\n\r\n")
            .expect("switch");
        let mut reached = Vec::new();
        engine.read_to_end(&mut reached).expect("engine read");
        reached
    });
    client.write_all(b"ping").expect("stdin");
    client.shutdown(Shutdown::Write).expect("close");
    relay(served, upstream, true, std::time::Duration::from_secs(5));
    assert_eq!(engine_side.join().expect("engine thread"), b"ping");
}

#[cfg(unix)]
#[test]
fn an_upgraded_session_stays_open_while_only_the_box_sends() {
    let (mut client, served) = box_connection();
    let (upstream, mut engine) = EngineStream::pair().expect("pair");
    // The engine is quiet for more than two of these, so every write of the box has to count, and
    // the box is never quiet for nearly as long, even on a busy machine.
    let idle = std::time::Duration::from_secs(1);
    served.set_read_timeout(Some(idle)).expect("box timeout");
    upstream
        .set_read_timeout(Some(idle))
        .expect("engine timeout");
    let engine_side = std::thread::spawn(move || {
        engine
            .write_all(b"HTTP/1.1 101 UPGRADED\r\nUpgrade: tcp\r\n\r\n")
            .expect("switch");
        // The engine then says nothing while it takes the box's input.
        let mut reached = Vec::new();
        engine.read_to_end(&mut reached).expect("engine read");
        reached
    });
    let feeder = std::thread::spawn(move || {
        for _ in 0..20 {
            client.write_all(b"x").expect("stdin");
            std::thread::sleep(std::time::Duration::from_millis(150));
        }
        client.shutdown(Shutdown::Write).expect("close");
    });
    let (sent, _) = relay(served, upstream, true, idle);
    feeder.join().expect("feeder");
    assert_eq!(sent, 20);
    assert_eq!(engine_side.join().expect("engine thread"), [b'x'; 20]);
}

#[cfg(unix)]
#[test]
fn a_held_engine_request_is_logged_under_the_engine_name() {
    let session = crate::session::Session::new(crate::policy::Context::default(), 10).unwrap();
    let (mut box_side, _client) = box_connection();
    let event = held(
        &mut box_side,
        &session,
        &engine_destination(),
        "container.privileged",
    );
    assert_eq!(event.host, "container-engine");
    assert_eq!(event.refusal, Some(Refusal::HeldEffect.code()));
    assert_eq!(event.effect, Some("container.privileged"));
    let refused = engine_refusal(&session, Refusal::BadRequest, &engine_destination());
    assert_eq!(refused.host, "container-engine");
}
