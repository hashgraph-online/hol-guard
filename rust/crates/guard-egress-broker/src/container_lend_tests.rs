use super::*;
use crate::request::parse_head;

fn head(text: &str) -> Head {
    parse_head(text.as_bytes()).expect("head")
}

#[test]
fn mounts_resolve_inside_the_roots_only() {
    let root = tempfile::tempdir().expect("root");
    let outside = tempfile::tempdir().expect("outside");
    std::fs::create_dir(root.path().join("src")).expect("src");
    let engine =
        Engine::new(PathBuf::from("/engine.sock"), &[root.path().to_path_buf()]).expect("engine");
    let inside = root.path().join("src");
    assert!(engine.inside(inside.to_str().unwrap()));
    let missing = root.path().join("not-yet/made");
    assert!(engine.inside(missing.to_str().unwrap()));
    assert!(!engine.inside(outside.path().to_str().unwrap()));
    let climbing = format!("{}/src/../..", root.path().display());
    assert!(!engine.inside(&climbing));
    assert!(!engine.inside("relative/path"));
    #[cfg(unix)]
    {
        let link = root.path().join("escape");
        std::os::unix::fs::symlink(outside.path(), &link).expect("link");
        assert!(!engine.inside(link.to_str().unwrap()));
        assert!(!engine.inside(link.join("deeper").to_str().unwrap()));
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
fn ownership_reads_the_session_label() {
    let container = br#"{"Config":{"Labels":{"org.hol.guard.session":"s-1"}}}"#;
    assert!(labelled(Kind::Container, container, "s-1"));
    assert!(!labelled(Kind::Container, container, "s-2"));
    let volume = br#"{"Labels":{"org.hol.guard.session":"s-1"}}"#;
    assert!(labelled(Kind::Volume, volume, "s-1"));
    assert!(!labelled(Kind::Network, br#"{"Labels":null}"#, "s-1"));
    assert!(!labelled(Kind::Container, volume, "s-1"));
    assert!(!labelled(Kind::Volume, b"not json", "s-1"));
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

#[cfg(unix)]
#[test]
fn a_missing_volume_is_made_with_the_label_and_a_foreign_one_is_refused() {
    use std::os::unix::net::UnixListener;
    let dir = tempfile::tempdir().expect("dir");
    let socket = dir.path().join("engine.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let engine = Engine::new(socket, &[]).expect("engine");
    let served = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for (index, connection) in listener.incoming().take(3).enumerate() {
            let mut connection = connection.expect("connection");
            let mut request = vec![0u8; 4096];
            let read = connection.read(&mut request).expect("read");
            seen.push(String::from_utf8_lossy(&request[..read]).into_owned());
            let answer: &[u8] = match index {
                0 => b"HTTP/1.0 404 Not Found\r\n\r\n{}",
                1 => b"HTTP/1.0 201 Created\r\n\r\n{}",
                _ => b"HTTP/1.0 200 OK\r\n\r\n{\"Labels\":{\"org.hol.guard.session\":\"other\"}}",
            };
            connection.write_all(answer).expect("answer");
        }
        seen
    });
    assert!(owns(&engine, Kind::Volume, "cache", "s-1"));
    assert!(!owns(&engine, Kind::Volume, "shared", "s-1"));
    let seen = served.join().expect("engine thread");
    assert!(seen[0].starts_with("GET /volumes/cache HTTP/1.0"));
    assert!(seen[1].starts_with("POST /volumes/create HTTP/1.0"));
    assert!(seen[1].contains(r#""org.hol.guard.session":"s-1""#));
    assert!(seen[2].starts_with("GET /volumes/shared HTTP/1.0"));
}
