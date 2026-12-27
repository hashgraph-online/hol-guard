use serde_json::{json, Value};

use crate::capability::Capability;
use crate::discovery::{rewrite, DiscoveryError, DiscoveryKind, MAX_DISCOVERY_BYTES};

const LISTEN: &str = "relay.test:4100";

fn run(kind: DiscoveryKind, body: Value) -> Value {
    let capability = Capability::from_token("cap");
    let out = rewrite(body.to_string().as_bytes(), kind, LISTEN, &capability).unwrap();
    serde_json::from_slice(&out).unwrap()
}

#[test]
fn the_version_socket_points_back_at_the_relay() {
    let out = run(
        DiscoveryKind::Version,
        json!({"Browser": "Chrome/140", "webSocketDebuggerUrl": "ws://browser.test:9222/devtools/browser/B1"}),
    );
    assert_eq!(
        out["webSocketDebuggerUrl"],
        "ws://relay.test:4100/cap/devtools/browser/B1"
    );
    assert_eq!(out["Browser"], "Chrome/140");
}

#[test]
fn list_entries_lose_front_end_urls_and_keep_only_servable_sockets() {
    let out = run(
        DiscoveryKind::List,
        json!([
            {
                "id": "P1",
                "url": "https://shop.example.com/",
                "webSocketDebuggerUrl": "wss://hosted.example.net/devtools/page/P1",
                "devtoolsFrontendUrl": "/devtools/inspector.html?ws=browser.test:9222/devtools/page/P1",
                "devtoolsFrontendUrlCompat": "/devtools/inspector.html?ws=browser.test:9222/devtools/page/P1"
            },
            {"id": "W1", "webSocketDebuggerUrl": "ws://browser.test:9222/devtools/worker/W1"},
            {"id": "X1", "webSocketDebuggerUrl": "http://elsewhere.test/devtools/page/X1"},
            {"id": "N1"}
        ]),
    );
    assert_eq!(
        out[0]["webSocketDebuggerUrl"],
        "ws://relay.test:4100/cap/devtools/page/P1"
    );
    assert_eq!(out[0]["url"], "https://shop.example.com/");
    assert!(
        out[0].get("devtoolsFrontendUrl").is_none()
            && out[0].get("devtoolsFrontendUrlCompat").is_none()
    );
    for index in 1..4 {
        assert!(
            out[index].get("webSocketDebuggerUrl").is_none(),
            "entry {index}"
        );
    }
}

#[test]
fn unexpected_bodies_are_refused() {
    let capability = Capability::from_token("cap");
    let refuse = |kind, body: &[u8]| rewrite(body, kind, LISTEN, &capability).unwrap_err();
    assert_eq!(
        refuse(DiscoveryKind::Version, b"not json"),
        DiscoveryError::NotJson
    );
    assert_eq!(
        refuse(DiscoveryKind::Version, b"[]"),
        DiscoveryError::UnexpectedShape
    );
    assert_eq!(
        refuse(DiscoveryKind::List, b"{}"),
        DiscoveryError::UnexpectedShape
    );
    assert_eq!(
        refuse(DiscoveryKind::List, b"[1]"),
        DiscoveryError::UnexpectedShape
    );
    let big = vec![b' '; MAX_DISCOVERY_BYTES + 1];
    assert_eq!(refuse(DiscoveryKind::List, &big), DiscoveryError::TooLarge);
}
