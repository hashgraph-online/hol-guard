use crate::caps::HANDSHAKE_HEAD_BYTES;
use crate::handshake::{
    accept_key, check_upgrade_response, client_request, parse_request, upgrade_response,
    HandshakeError, Request, UpgradeRequest,
};

// The sample key and answer from RFC 6455 section 1.3.
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

fn upgrade(extra: &str) -> String {
    format!(
        "GET /cap/devtools/page/A1 HTTP/1.1\r\nHost: relay.test\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\n{extra}\r\n"
    )
}

#[test]
fn the_accept_key_matches_the_rfc_example() {
    assert_eq!(accept_key(KEY), ACCEPT);
}

#[test]
fn an_upgrade_is_parsed_and_an_offered_extension_is_declined() {
    let head = upgrade("Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n");
    let (request, used) = parse_request(head.as_bytes()).unwrap().unwrap();
    assert_eq!(used, head.len());
    assert_eq!(
        request,
        Request::Upgrade(UpgradeRequest {
            path: "/cap/devtools/page/A1".to_owned(),
            key: KEY.to_owned()
        })
    );
    let answer = String::from_utf8(upgrade_response(KEY)).unwrap();
    assert!(answer.starts_with("HTTP/1.1 101 "));
    assert!(answer.contains(&format!("Sec-WebSocket-Accept: {ACCEPT}\r\n")));
    assert!(!answer.to_ascii_lowercase().contains("extensions"));
}

#[test]
fn a_plain_get_is_a_discovery_read() {
    let head = "GET /cap/json/version HTTP/1.1\r\nHost: relay.test\r\n\r\n";
    assert_eq!(
        parse_request(head.as_bytes()),
        Ok(Some((
            Request::Get {
                path: "/cap/json/version".to_owned()
            },
            head.len()
        )))
    );
}

#[test]
fn a_partial_head_waits_until_the_cap() {
    let head = upgrade("");
    assert_eq!(parse_request(&head.as_bytes()[..head.len() - 2]), Ok(None));
    let mut long = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
    long.resize(HANDSHAKE_HEAD_BYTES, b'a');
    assert_eq!(parse_request(&long), Err(HandshakeError::HeadTooLarge));
}

#[test]
fn bad_upgrades_are_refused() {
    let post = "POST /cap/json HTTP/1.1\r\nHost: relay.test\r\n\r\n";
    assert_eq!(
        parse_request(post.as_bytes()),
        Err(HandshakeError::MethodNotAllowed)
    );
    let version = upgrade("").replace("Version: 13", "Version: 8");
    assert_eq!(
        parse_request(version.as_bytes()),
        Err(HandshakeError::UnsupportedVersion)
    );
    let short_key = upgrade("").replace(KEY, "c2hvcnQ=");
    assert_eq!(
        parse_request(short_key.as_bytes()),
        Err(HandshakeError::InvalidKey)
    );
    let no_connection = upgrade("").replace("keep-alive, Upgrade", "keep-alive");
    assert_eq!(
        parse_request(no_connection.as_bytes()),
        Err(HandshakeError::NotUpgrade)
    );
    assert_eq!(
        parse_request(b"\x00\x01garbage\r\n\r\n"),
        Err(HandshakeError::Malformed)
    );
}

#[test]
fn the_upstream_request_carries_the_hosted_header_and_refuses_injection() {
    let head = client_request(
        "browser.test:9222",
        "/devtools/browser/B1",
        KEY,
        Some(("X-Session-Auth", "opaque")),
    )
    .unwrap();
    let head = String::from_utf8(head).unwrap();
    assert!(head.starts_with("GET /devtools/browser/B1 HTTP/1.1\r\nHost: browser.test:9222\r\n"));
    assert!(head.contains("X-Session-Auth: opaque\r\n"));
    assert!(!head.to_ascii_lowercase().contains("extensions"));
    for (host, path, extra) in [
        ("browser.test", "/devtools/x\r\nEvil: 1", None),
        ("browser test", "/devtools/x", None),
        ("browser.test", "devtools/x", None),
        ("browser.test", "/devtools/x", Some(("Bad Name", "v"))),
        (
            "browser.test",
            "/devtools/x",
            Some(("X-Auth", "v\r\nEvil: 1")),
        ),
    ] {
        assert_eq!(
            client_request(host, path, KEY, extra),
            Err(HandshakeError::Malformed),
            "{host} {path}"
        );
    }
}

fn answer(extra: &str) -> String {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ACCEPT}\r\n{extra}\r\n"
    )
}

#[test]
fn the_upstream_answer_is_checked() {
    let good = answer("");
    assert_eq!(
        check_upgrade_response(good.as_bytes(), KEY),
        Ok(Some(good.len()))
    );
    assert_eq!(
        check_upgrade_response(&good.as_bytes()[..10], KEY),
        Ok(None)
    );
    let refused = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(
        check_upgrade_response(refused.as_bytes(), KEY),
        Err(HandshakeError::UpstreamRefused)
    );
    let wrong = answer("").replace(ACCEPT, "AAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    assert_eq!(
        check_upgrade_response(wrong.as_bytes(), KEY),
        Err(HandshakeError::AcceptMismatch)
    );
    for extra in [
        "Sec-WebSocket-Extensions: permessage-deflate\r\n",
        "Sec-WebSocket-Protocol: x\r\n",
    ] {
        assert_eq!(
            check_upgrade_response(answer(extra).as_bytes(), KEY),
            Err(HandshakeError::UpstreamNegotiated)
        );
    }
}
