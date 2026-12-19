//! The listener end to end against a fake browser on loopback.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::command::{CommandFacts, RelayDecider, RelayDecision};
use crate::frame::{decode, encode, new_mask, Frame, Opcode, Sender};
use crate::handshake::{
    check_upgrade_response, client_request, new_client_key, parse_request, upgrade_response,
    Request,
};
use crate::http::read_head;
use crate::message::{to_frame, Message};
use crate::pump::leading_id;
use crate::serve::{DeciderFactory, Relay, RelayConfig};
use crate::upstream::Upstream;

const BLOCKED: &str = "https://bank.example.com";

/// Set while a `Runtime.compileScript` decision is under way.
static DECIDING: AtomicBool = AtomicBool::new(false);
/// Set once the driver has seen the page move: the relay reads an event before passing it on.
static MOVED_SEEN: AtomicBool = AtomicBool::new(false);

/// Waits until `flag` is set, for at most ten seconds.
fn wait_for(flag: &AtomicBool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !flag.load(Ordering::SeqCst) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Holds every command on one site and forwards the rest. A `Runtime.compileScript` decision
/// waits, as one waiting on the person would, until the driver has seen the page move.
pub(crate) struct HoldOneSite;

impl RelayDecider for HoldOneSite {
    fn decide(&mut self, facts: &CommandFacts) -> RelayDecision {
        if facts.method == "Runtime.compileScript" {
            DECIDING.store(true, Ordering::SeqCst);
            wait_for(&MOVED_SEEN);
        }
        if facts.site.as_deref() == Some(BLOCKED) {
            RelayDecision::Hold {
                reason: format!("{} on a held site", facts.method),
            }
        } else {
            RelayDecision::Forward
        }
    }
}

/// A fake browser: answers discovery, upgrades sockets, records each command's method, answers
/// each with an empty result and reports a navigation as a committed main-frame navigation.
/// After `Runtime.enable`, the page moves to another site on its own once a decision starts.
pub(crate) struct Browser {
    pub(crate) address: String,
    pub(crate) methods: Arc<Mutex<Vec<String>>>,
    /// Every connection, in the order the browser took them.
    pub(crate) sockets: Arc<Mutex<Vec<TcpStream>>>,
    connections: Arc<AtomicUsize>,
}

pub(crate) fn browser() -> Browser {
    browser_refusing("")
}

/// A browser that answers `refused` with an error.
pub(crate) fn browser_refusing(refused: &'static str) -> Browser {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let methods = Arc::new(Mutex::new(Vec::new()));
    let connections = Arc::new(AtomicUsize::new(0));
    let sockets = Arc::new(Mutex::new(Vec::new()));
    let (seen, count, own) = (methods.clone(), connections.clone(), address.clone());
    let taken = sockets.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            count.fetch_add(1, Ordering::SeqCst);
            taken.lock().unwrap().push(stream.try_clone().unwrap());
            let (seen, own) = (seen.clone(), own.clone());
            std::thread::spawn(move || serve_browser(stream, &own, &seen, refused));
        }
    });
    Browser {
        address,
        methods,
        sockets,
        connections,
    }
}

/// Serves one connection, then closes it even though the test keeps a handle: on Windows a
/// relay thread blocked reading this socket only wakes when this side closes.
fn serve_browser(stream: TcpStream, own: &str, seen: &Mutex<Vec<String>>, refused: &str) {
    let closing = stream.try_clone();
    serve_connection(stream, own, seen, refused);
    if let Ok(closing) = closing {
        let _ = closing.shutdown(Shutdown::Both);
    }
}

fn serve_connection(mut stream: TcpStream, own: &str, seen: &Mutex<Vec<String>>, refused: &str) {
    let Ok(Ok((request, _))) = read_head(&mut stream, parse_request) else {
        return;
    };
    match request {
        Request::Get { path } => {
            let body = if path == "/json/version" {
                json!({"Browser": "Fake/1", "webSocketDebuggerUrl": format!("ws://{own}/devtools/browser/B1")})
            } else {
                json!([{"id": "P1", "url": "https://docs.example.com/", "webSocketDebuggerUrl": format!("ws://{own}/devtools/page/P1")}])
            };
            let _ = crate::http::json(&mut stream, body.to_string().as_bytes());
        }
        Request::Upgrade(upgrade) => {
            let _ = stream.write_all(&upgrade_response(&upgrade.key));
            let mut buf = Vec::new();
            while let Some(message) = read_message(&mut stream, &mut buf, Sender::Client) {
                let Message::Text(text) = message else { return };
                let command: Value = serde_json::from_str(&text).unwrap();
                let method = command["method"].as_str().unwrap_or_default().to_owned();
                seen.lock().unwrap().push(method.clone());
                if method == "Runtime.enable" {
                    let mut later = stream.try_clone().unwrap();
                    std::thread::spawn(move || {
                        wait_for(&DECIDING);
                        let event = json!({"method": "Page.frameNavigated", "params": {"frame": {"id": "F1", "url": "https://shop.example.com/"}}});
                        send(&mut later, &Message::Text(event.to_string()), false);
                    });
                }
                if method == "Page.navigate" {
                    let event = json!({"method": "Page.frameNavigated", "params": {"frame": {"id": "F1", "url": command["params"]["url"]}}});
                    send(&mut stream, &Message::Text(event.to_string()), false);
                }
                let reply = if method == refused {
                    json!({"id": command["id"], "error": {"code": -32000, "message": "refused"}})
                } else {
                    json!({"id": command["id"], "result": {}})
                };
                send(&mut stream, &Message::Text(reply.to_string()), false);
            }
        }
    }
}

pub(crate) fn read_message(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    sender: Sender,
) -> Option<Message> {
    let mut chunk = [0_u8; 4096];
    loop {
        if let Some((frame, used)) = decode(buf, sender, 1 << 20).ok()? {
            buf.drain(..used);
            return Some(match frame.opcode {
                Opcode::Text => Message::Text(String::from_utf8(frame.payload).ok()?),
                Opcode::Binary => Message::Binary(frame.payload),
                Opcode::Close => Message::Close(
                    frame
                        .payload
                        .get(..2)
                        .map(|code| u16::from_be_bytes([code[0], code[1]])),
                ),
                Opcode::Ping => Message::Ping(frame.payload),
                Opcode::Pong => Message::Pong(frame.payload),
                Opcode::Continuation => return None,
            });
        }
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..read]);
    }
}

pub(crate) fn send(stream: &mut TcpStream, message: &Message, masked: bool) {
    let mask = masked.then(|| new_mask().unwrap());
    let _ = stream.write_all(&encode(&to_frame(message), mask));
}

/// A relay for `browser`, served on its own thread: its listen address and capability prefix.
fn relay(browser: &Browser) -> (String, String) {
    relay_to(&format!("http://{}", browser.address))
}

/// A relay for the upstream endpoint `upstream`, as [`relay`].
fn relay_to(upstream: &str) -> (String, String) {
    let config = RelayConfig {
        upstream: Upstream::parse(upstream).unwrap(),
        listen_port: 0,
        upstream_header: None,
    };
    let relay = Relay::bind(config).unwrap();
    let endpoint = relay.endpoint();
    let listen = relay.local_addr().to_string();
    let decider: Arc<DeciderFactory> = Arc::new(|| Box::new(HoldOneSite));
    std::thread::spawn(move || relay.serve(decider));
    let prefix = endpoint
        .strip_prefix(&format!("http://{listen}"))
        .unwrap()
        .to_owned();
    (listen, prefix)
}

pub(crate) fn http_get(listen: &str, path: &str) -> String {
    let mut stream = TcpStream::connect(listen).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(stream, "GET {path} HTTP/1.1\r\nHost: {listen}\r\n\r\n").unwrap();
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
    answer
}

/// Opens a driver socket through the relay; `None` when the upgrade is refused.
pub(crate) fn open(listen: &str, path: &str) -> Option<(TcpStream, Vec<u8>)> {
    let mut stream = TcpStream::connect(listen).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let key = new_client_key().unwrap();
    stream
        .write_all(&client_request(listen, path, &key, None).unwrap())
        .unwrap();
    match read_head(&mut stream, |buf| {
        check_upgrade_response(buf, &key).map(|done| done.map(|used| ((), used)))
    }) {
        Ok(Ok(((), leftover))) => Some((stream, leftover)),
        _ => None,
    }
}

/// Opens a driver socket once the relay has freed its slot from an earlier driver.
pub(crate) fn open_when_free(listen: &str, path: &str) -> (TcpStream, Vec<u8>) {
    for _ in 0..100 {
        if let Some(opened) = open(listen, path) {
            return opened;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("the relay never freed its driver slot");
}

pub(crate) fn command(stream: &mut TcpStream, buf: &mut Vec<u8>, text: Value) -> Value {
    let id = text["id"].as_u64().unwrap();
    send(stream, &Message::Text(text.to_string()), true);
    loop {
        let Some(Message::Text(reply)) = read_message(stream, buf, Sender::Server) else {
            panic!("the relay closed the socket");
        };
        let reply: Value = serde_json::from_str(&reply).unwrap();
        if reply["id"] == id {
            return reply;
        }
    }
}

#[test]
fn discovery_points_the_driver_back_at_the_relay() {
    let browser = browser();
    let (listen, prefix) = relay(&browser);
    let answer = http_get(&listen, &format!("{prefix}/json/version"));
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    assert!(
        answer.contains(&format!("ws://{listen}{prefix}/devtools/browser/B1")),
        "{answer}"
    );
    assert!(!answer.contains(&browser.address), "{answer}");
    let list = http_get(&listen, &format!("{prefix}/json/list"));
    assert!(
        list.contains(&format!("ws://{listen}{prefix}/devtools/page/P1")),
        "{list}"
    );
}

#[test]
fn a_request_without_the_capability_never_reaches_the_browser() {
    let browser = browser();
    let (listen, _) = relay(&browser);
    for path in ["/json/version", "/devtools/page/P1", "/wrong/json/list"] {
        let answer = http_get(&listen, path);
        assert!(answer.starts_with("HTTP/1.1 404 "), "{path}: {answer}");
    }
    assert!(open(&listen, "/devtools/page/P1").is_none());
    assert_eq!(browser.connections.load(Ordering::SeqCst), 0);
}

#[test]
fn commands_are_decided_on_their_site_and_held_ones_never_reach_the_browser() {
    let browser = browser();
    let (listen, prefix) = relay(&browser);
    let (mut driver, mut buf) = open(&listen, &format!("{prefix}/devtools/page/P1")).unwrap();
    let held = command(
        &mut driver,
        &mut buf,
        json!({"id": 1, "method": "Page.navigate", "params": {"url": "https://bank.example.com/login"}}),
    );
    assert_eq!(
        held,
        json!({"id": 1, "error": {"code": -32000, "message": "Held by HOL Guard: Page.navigate on a held site"}})
    );
    let moved = command(
        &mut driver,
        &mut buf,
        json!({"id": 2, "method": "Page.navigate", "params": {"url": "https://docs.example.com/"}}),
    );
    assert_eq!(moved, json!({"id": 2, "result": {}}));
    let shot = command(
        &mut driver,
        &mut buf,
        json!({"id": 3, "method": "Page.captureScreenshot"}),
    );
    assert_eq!(shot, json!({"id": 3, "result": {}}));
    assert_eq!(
        *browser.methods.lock().unwrap(),
        ["Page.navigate", "Page.captureScreenshot"]
    );
}

#[test]
fn a_command_whose_page_moved_during_the_decision_is_held() {
    let browser = browser();
    let (listen, prefix) = relay(&browser);
    let (mut driver, mut buf) = open(&listen, &format!("{prefix}/devtools/page/P1")).unwrap();
    for (id, method) in [(1, "Page.navigate"), (2, "Runtime.enable")] {
        let reply = command(
            &mut driver,
            &mut buf,
            json!({"id": id, "method": method, "params": {"url": "https://docs.example.com/"}}),
        );
        assert_eq!(reply, json!({"id": id, "result": {}}));
    }
    let compile =
        json!({"id": 3, "method": "Runtime.compileScript", "params": {"expression": "1"}});
    send(&mut driver, &Message::Text(compile.to_string()), true);
    let held = loop {
        let Some(Message::Text(text)) = read_message(&mut driver, &mut buf, Sender::Server) else {
            panic!("the relay closed the socket");
        };
        let message: Value = serde_json::from_str(&text).unwrap();
        if message["method"] == "Page.frameNavigated" {
            MOVED_SEEN.store(true, Ordering::SeqCst);
        } else if message["id"] == 3 {
            break message;
        }
    };
    assert_eq!(
        held["error"]["message"],
        "Held by HOL Guard: the page changed while Guard decided this command; send it again"
    );
    assert_eq!(
        *browser.methods.lock().unwrap(),
        ["Page.navigate", "Runtime.enable"]
    );
}

#[test]
fn only_the_browser_socket_the_operator_named_is_opened() {
    let browser = browser();
    let (listen, prefix) = relay_to(&format!("ws://{}/devtools/browser/B1", browser.address));
    assert!(open(&listen, &format!("{prefix}/devtools/browser/B2")).is_none());
    assert_eq!(browser.connections.load(Ordering::SeqCst), 0);
    let (mut driver, mut buf) = open(&listen, &format!("{prefix}/devtools/browser/B1")).unwrap();
    let reply = command(
        &mut driver,
        &mut buf,
        json!({"id": 1, "method": "Browser.getVersion"}),
    );
    assert_eq!(reply, json!({"id": 1, "result": {}}));
}

#[test]
fn a_second_driver_is_refused_while_one_is_connected() {
    let browser = browser();
    let (listen, prefix) = relay(&browser);
    let path = format!("{prefix}/devtools/page/P1");
    let (mut first, mut buf) = open(&listen, &path).unwrap();
    assert!(open(&listen, &path).is_none());
    let reply = command(
        &mut first,
        &mut buf,
        json!({"id": 1, "method": "Page.enable"}),
    );
    assert_eq!(reply, json!({"id": 1, "result": {}}));
}

#[test]
fn a_binary_message_or_a_non_command_closes_the_connection() {
    let browser = browser();
    let (listen, prefix) = relay(&browser);
    let path = format!("{prefix}/devtools/page/P1");
    let cases = [
        (Message::Binary(vec![1, 2]), 1003),
        (
            Message::Text("{\"method\":\"Page.enable\"}".to_owned()),
            1008,
        ),
    ];
    for (message, code) in cases {
        let (mut driver, mut buf) = open_when_free(&listen, &path);
        send(&mut driver, &message, true);
        assert_eq!(
            read_message(&mut driver, &mut buf, Sender::Server),
            Some(Message::Close(Some(code)))
        );
    }
    assert!(browser.methods.lock().unwrap().is_empty());
}

#[test]
fn an_unmasked_driver_frame_closes_with_a_protocol_error() {
    let browser = browser();
    let (listen, prefix) = relay(&browser);
    let (mut driver, mut buf) = open(&listen, &format!("{prefix}/devtools/page/P1")).unwrap();
    let frame = Frame {
        fin: true,
        opcode: Opcode::Text,
        payload: b"{}".to_vec(),
    };
    driver.write_all(&encode(&frame, None)).unwrap();
    assert_eq!(
        read_message(&mut driver, &mut buf, Sender::Server),
        Some(Message::Close(Some(1002)))
    );
}

#[test]
fn a_reply_id_is_read_without_parsing_the_reply() {
    assert_eq!(
        leading_id("{\"id\":42,\"result\":{\"data\":\"...\"}}"),
        Some(42)
    );
    assert_eq!(leading_id("{\"id\":7}"), Some(7));
    for other in [
        "{\"method\":\"Page.loadEventFired\"}",
        "{\"id\":\"7\"}",
        "{\"id\":7x}",
        "{\"id\":}",
    ] {
        assert_eq!(leading_id(other), None, "{other}");
    }
}
