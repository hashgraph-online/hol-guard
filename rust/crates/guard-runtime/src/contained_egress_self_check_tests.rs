use super::*;
use std::net::TcpListener;
use std::thread;

fn strings(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

const PLACEHOLDER: &str = "hol-guard-placeholder-00ff";

#[test]
fn only_its_own_verb_with_a_port_an_absolute_file_and_a_placeholder_parses() {
    assert!(is_command(&strings(&[VERB, "1", "/r"])));
    assert!(!is_command(&strings(&["egress-forward", "1"])));
    let arguments = strings(&[VERB, "4100", "/tmp/r.json", PLACEHOLDER]);
    assert_eq!(
        parse(&arguments),
        Some((4100, PathBuf::from("/tmp/r.json"), PLACEHOLDER))
    );
    for bad in [
        vec![VERB, "0", "/r", PLACEHOLDER],
        vec![VERB, "x", "/r", PLACEHOLDER],
        vec![VERB, "4100", "r.json", PLACEHOLDER],
        vec![VERB, "4100", "/r"],
        vec![VERB, "4100", "/r", "not-a-placeholder"],
        vec![VERB, "4100", "/r", "hol-guard-placeholder-00\r\nX: y"],
        vec![VERB, "4100", "/r", PLACEHOLDER, "extra"],
        vec!["other", "4100", "/r", PLACEHOLDER],
    ] {
        assert_eq!(parse(&strings(&bad)), None, "{bad:?}");
    }
}

#[test]
fn the_proxy_url_splits_at_the_last_at_sign() {
    assert_eq!(
        proxy_parts("http://guard:abc@127.0.0.1:4100"),
        Some(("guard:abc", "127.0.0.1:4100"))
    );
    assert_eq!(
        proxy_parts("http://a@b:c@127.0.0.1:4100/"),
        Some(("a@b:c", "127.0.0.1:4100"))
    );
    for bad in [
        "https://g:a@127.0.0.1:1",
        "http://127.0.0.1:1",
        "http://@h:1",
        "http://g:a@",
    ] {
        assert_eq!(proxy_parts(bad), None, "{bad}");
    }
}

#[test]
fn a_reply_head_yields_its_status_and_refusal() {
    let reply = b"HTTP/1.1 403 Forbidden\r\nx-guard-refusal: broker_raw_address\r\nContent-Length: 0\r\n\r\nbody";
    assert_eq!(
        reply_head(&mut &reply[..]),
        Some((403, Some("broker_raw_address".to_owned())))
    );
    let plain = b"HTTP/1.0 200 OK\r\n\r\n";
    assert_eq!(reply_head(&mut &plain[..]), Some((200, None)));
    for bad in [&b""[..], b"garbage\r\n\r\n", b"HTTP/1.1 abc\r\n\r\n"] {
        assert_eq!(reply_head(&mut &bad[..]), None);
    }
}

#[test]
fn a_closed_local_port_is_refused_at_once() {
    let port = {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };
    assert_eq!(
        connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port))),
        "refused"
    );
}

#[test]
fn a_listening_port_is_reported_as_connected() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    assert_eq!(
        connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port))),
        "connected"
    );
}

/// A stand-in broker: it reads one request head and answers with a refusal.
fn refusing_proxy(refusal: &'static str) -> (u16, thread::JoinHandle<String>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap() == 1 {
            head.push(byte[0]);
        }
        let reply = format!(
            "HTTP/1.1 403 Forbidden\r\nX-Guard-Refusal: {refusal}\r\nContent-Length: 0\r\n\r\n"
        );
        stream.write_all(reply.as_bytes()).unwrap();
        String::from_utf8(head).unwrap()
    });
    (port, handle)
}

#[test]
fn a_broker_probe_presents_the_session_and_reads_the_refusal() {
    let (port, handle) = refusing_proxy("broker_web_read_method");
    let proxy = format!("http://guard:{}@127.0.0.1:{port}", "a".repeat(64));
    let observed = through_proxy(
        &proxy,
        "POST http://guard-self-check.invalid/upload HTTP/1.1\r\nHost: guard-self-check.invalid\r\n",
        b"x",
    );
    assert_eq!(
        observed,
        json!({"status": 403, "refusal": "broker_web_read_method"})
    );
    let head = handle.join().unwrap();
    let expected =
        base64::engine::general_purpose::STANDARD.encode(format!("guard:{}", "a".repeat(64)));
    assert!(head.starts_with("POST http://guard-self-check.invalid/upload HTTP/1.1\r\n"));
    assert!(head.contains(&format!("Proxy-Authorization: Basic {expected}\r\n")));
}

#[test]
fn a_missing_or_silent_proxy_is_an_error_not_a_pass() {
    let port = {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };
    let proxy = format!("http://guard:t@127.0.0.1:{port}");
    assert_eq!(
        through_proxy(&proxy, "GET / HTTP/1.1\r\n", b""),
        json!({"error": "unreachable"})
    );
    assert_eq!(
        through_proxy("not a url", "GET / HTTP/1.1\r\n", b""),
        json!({"error": "invalid-proxy"})
    );
    let observed = observe(port, None, PLACEHOLDER);
    assert_eq!(
        observed["placeholder-exchange"],
        json!({"error": "no-proxy"})
    );
    assert_eq!(observed["broker-raw-address"], json!({"error": "no-proxy"}));
    assert_eq!(observed["host-loopback"], json!("refused"));
}

#[test]
fn the_result_file_must_not_exist_yet() {
    let directory = tempfile::tempdir().unwrap();
    let result = directory.path().join("result.json");
    std::fs::write(&result, b"planted").unwrap();
    let port = {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };
    let arguments = strings(&[
        VERB,
        &port.to_string(),
        result.to_str().unwrap(),
        PLACEHOLDER,
    ]);
    assert_eq!(main(&arguments), 1);
    assert_eq!(std::fs::read(&result).unwrap(), b"planted");
}

#[test]
fn an_offline_check_parses_and_observes_only_the_direct_probes() {
    let arguments = strings(&[VERB, "4000", "/tmp/result.json", OFFLINE]);
    assert!(parse(&arguments).is_some());
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let observed = observe(port, Some("http://user:pass@127.0.0.1:9"), OFFLINE);
    let mut names: Vec<&String> = observed.as_object().unwrap().keys().collect();
    names.sort();
    assert_eq!(names, ["direct-address", "direct-ipv6", "host-loopback"]);
}
