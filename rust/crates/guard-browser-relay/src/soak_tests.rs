//! BP-T084: the relay's bounds under sustained load, and the time it spends on each forwarded
//! frame.
//!
//! The soak drives thousands of commands through a live listener to a fake browser that emits an
//! event before every reply and answers screenshots with a large payload. The queue test pipelines
//! past the awaiting-reply cap against a browser that never answers. The latency test times the
//! relay's own work on one frame in each direction, without the sockets, and requires a p95 under
//! one millisecond.

use std::hint::black_box;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::caps::{COMMANDS_AWAITING_REPLY, MESSAGE_BYTES};
use crate::command::{facts, parse_command, CommandFacts, RelayDecider, RelayDecision};
use crate::frame::{decode, encode, new_mask, Sender};
use crate::handshake::{parse_request, upgrade_response, Request};
use crate::http::read_head;
use crate::message::{to_frame, Message, Reassembler};
use crate::pump::{observe, Pending};
use crate::serve::{DeciderFactory, Relay, RelayConfig};
use crate::serve_tests::{open, read_message, send};
use crate::targets::Tracker;
use crate::upstream::Upstream;
use crate::wire::Writer;

const GRANTED: &str = "https://docs.example.com";
const SOAK_COMMANDS: u64 = 5_000;
const LATENCY_SAMPLES: usize = 2_000;
const SCREENSHOT_BYTES: usize = 256 * 1024;
const P95_LIMIT: Duration = Duration::from_millis(1);

/// A live site grant: forwards commands on the granted site and holds everything else.
struct Grant;

impl RelayDecider for Grant {
    fn decide(&mut self, facts: &CommandFacts) -> RelayDecision {
        if facts.site.as_deref() == Some(GRANTED) {
            RelayDecision::Forward
        } else {
            RelayDecision::Hold {
                reason: "no grant".to_owned(),
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Mode {
    /// Sends an event, then the reply. Screenshots get a large payload.
    Answer,
    /// Reads commands and never replies.
    Silent,
}

/// A fake browser that upgrades every socket and counts the commands it receives.
fn browser(mode: Mode) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let received = Arc::new(AtomicUsize::new(0));
    let count = received.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let count = count.clone();
            std::thread::spawn(move || serve_browser(stream, mode, &count));
        }
    });
    (address, received)
}

fn serve_browser(mut stream: TcpStream, mode: Mode, received: &AtomicUsize) {
    let Ok(Ok((Request::Upgrade(upgrade), _))) = read_head(&mut stream, parse_request) else {
        return;
    };
    let _ = stream.write_all(&upgrade_response(&upgrade.key));
    let _ = stream.set_nodelay(true);
    let mut buf = Vec::new();
    let mut context = 0_u64;
    while let Some(Message::Text(text)) = read_message(&mut stream, &mut buf, Sender::Client) {
        received.fetch_add(1, Ordering::SeqCst);
        if let Mode::Silent = mode {
            continue;
        }
        let command: Value = serde_json::from_str(&text).unwrap();
        let event = if command["method"] == "Page.navigate" {
            json!({"method": "Page.frameNavigated", "params": {"frame": {"id": "F1", "url": command["params"]["url"]}}})
        } else {
            context += 1;
            json!({"method": "Runtime.executionContextCreated", "params": {"context": {"id": context, "auxData": {"frameId": "F1"}}}})
        };
        send(&mut stream, &Message::Text(event.to_string()), false);
        send(&mut stream, &Message::Text(reply(&command)), false);
    }
}

fn reply(command: &Value) -> String {
    if command["method"] == "Page.captureScreenshot" {
        json!({"id": command["id"], "result": {"data": "A".repeat(SCREENSHOT_BYTES)}}).to_string()
    } else {
        json!({"id": command["id"], "result": {}}).to_string()
    }
}

/// A relay to `upstream` under a live grant: its listen address and page socket path.
fn relay(upstream: &str) -> (String, String) {
    let config = RelayConfig {
        upstream: Upstream::parse(&format!("http://{upstream}")).unwrap(),
        listen_port: 0,
        upstream_header: None,
    };
    let relay = Relay::bind(config).unwrap();
    let endpoint = relay.endpoint();
    let listen = relay.local_addr().to_string();
    let decider: Arc<DeciderFactory> = Arc::new(|| Box::new(Grant));
    std::thread::spawn(move || relay.serve(decider));
    let prefix = endpoint
        .strip_prefix(&format!("http://{listen}"))
        .unwrap()
        .to_owned();
    (listen, format!("{prefix}/devtools/page/P1"))
}

/// Reads until the reply to `id`, skipping the events before it.
fn reply_to(stream: &mut TcpStream, buf: &mut Vec<u8>, id: u64) -> Value {
    loop {
        let Some(Message::Text(text)) = read_message(stream, buf, Sender::Server) else {
            panic!("the relay closed the socket before replying to {id}");
        };
        let message: Value = serde_json::from_str(&text).unwrap();
        if message["id"] == id {
            return message;
        }
    }
}

fn p95(samples: &mut [Duration]) -> Duration {
    samples.sort_unstable();
    samples[samples.len() * 95 / 100]
}

fn command_text(id: u64) -> Value {
    match id % 10 {
        0 => {
            json!({"id": id, "method": "Page.navigate", "params": {"url": "https://bank.example.com/"}})
        }
        1 => json!({"id": id, "method": "Page.captureScreenshot"}),
        _ => {
            json!({"id": id, "method": "Runtime.evaluate", "params": {"expression": "document.title"}})
        }
    }
}

#[test]
fn a_long_session_under_a_grant_stays_correct_and_bounded() {
    let (upstream, received) = browser(Mode::Answer);
    let (listen, path) = relay(&upstream);
    let (mut driver, mut buf) = open(&listen, &path).unwrap();
    send(
        &mut driver,
        &Message::Text(
            json!({"id": 0, "method": "Page.navigate", "params": {"url": "https://docs.example.com/"}}).to_string(),
        ),
        true,
    );
    assert_eq!(reply_to(&mut driver, &mut buf, 0)["result"], json!({}));
    let mut round_trips = Vec::new();
    let mut forwarded = 1;
    for id in 1..=SOAK_COMMANDS {
        let started = Instant::now();
        send(
            &mut driver,
            &Message::Text(command_text(id).to_string()),
            true,
        );
        let answer = reply_to(&mut driver, &mut buf, id);
        round_trips.push(started.elapsed());
        match id % 10 {
            0 => assert_eq!(
                answer["error"]["message"], "Held by HOL Guard: no grant",
                "{id}"
            ),
            1 => {
                forwarded += 1;
                let data = answer["result"]["data"].as_str().unwrap();
                assert_eq!(data.len(), SCREENSHOT_BYTES, "{id}");
            }
            _ => {
                forwarded += 1;
                assert_eq!(answer["result"], json!({}), "{id}");
            }
        }
    }
    assert_eq!(received.load(Ordering::SeqCst), forwarded);
    eprintln!(
        "relay soak: {SOAK_COMMANDS} commands, round-trip p95 {:?} (driver, relay and fake browser together)",
        p95(&mut round_trips)
    );
}

#[test]
fn a_message_never_waits_for_the_peer_to_acknowledge_the_last_one() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    assert!(!stream.nodelay().unwrap());
    let _writer = Writer::new(stream.try_clone().unwrap(), false);
    assert!(stream.nodelay().unwrap());
}

#[test]
fn commands_past_the_awaiting_reply_cap_are_held_and_never_reach_the_browser() {
    let (upstream, received) = browser(Mode::Silent);
    let (listen, path) = relay(&upstream);
    let (mut driver, mut buf) = open(&listen, &path).unwrap();
    // The page has no committed site yet, so the grant would hold everything: give the relay a
    // command it forwards by destination instead.
    let extra = 3;
    let total = COMMANDS_AWAITING_REPLY as u64 + extra;
    for id in 1..=total {
        let text = json!({"id": id, "method": "Page.navigate", "params": {"url": "https://docs.example.com/"}});
        send(&mut driver, &Message::Text(text.to_string()), true);
    }
    for id in COMMANDS_AWAITING_REPLY as u64 + 1..=total {
        let answer = reply_to(&mut driver, &mut buf, id);
        assert_eq!(
            answer["error"]["message"],
            "Held by HOL Guard: too many commands are waiting for the browser"
        );
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while received.load(Ordering::SeqCst) < COMMANDS_AWAITING_REPLY && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(received.load(Ordering::SeqCst), COMMANDS_AWAITING_REPLY);
}

#[test]
fn the_relay_spends_under_a_millisecond_on_each_forwarded_frame_at_p95() {
    let mut tracker = Tracker::for_page("P1");
    tracker.observe(
        "Page.frameNavigated",
        &json!({"frame": {"id": "F1", "url": "https://docs.example.com/"}}),
        None,
    );
    let tracker = Mutex::new(tracker);
    let pending: Pending = Arc::default();
    let mut decider = Grant;
    let mask = new_mask().unwrap();
    let command = encode(
        &to_frame(&Message::Text(command_text(2).to_string())),
        Some(mask),
    );
    let event = encode(
        &to_frame(&Message::Text(
            json!({"method": "Runtime.executionContextCreated", "params": {"context": {"id": 7, "auxData": {"frameId": "F1"}}}}).to_string(),
        )),
        None,
    );
    let screenshot = encode(&to_frame(&Message::Text(reply(&command_text(1)))), None);
    let (mut from_driver, mut from_browser) = (
        Reassembler::new(MESSAGE_BYTES),
        Reassembler::new(MESSAGE_BYTES),
    );
    let mut timings = [Vec::new(), Vec::new(), Vec::new()];
    for _ in 0..LATENCY_SAMPLES {
        // Driver to browser: decode, parse, reduce to facts, decide, re-mask.
        let started = Instant::now();
        let (frame, _) = decode(&command, Sender::Client, MESSAGE_BYTES)
            .unwrap()
            .unwrap();
        let Some(Message::Text(text)) = from_driver.push(frame).unwrap() else {
            panic!("a whole command frame is one message");
        };
        let parsed = parse_command(&text).unwrap();
        let decision = decider.decide(&facts(&parsed, &tracker.lock().unwrap()));
        assert_eq!(decision, RelayDecision::Forward);
        let mask = new_mask().unwrap();
        black_box(encode(&to_frame(&Message::Text(text)), Some(mask)));
        timings[0].push(started.elapsed());
        // Browser to driver: an event updates tracking; a reply only releases its slot.
        for (bytes, slot) in [(&event, 1), (&screenshot, 2)] {
            let started = Instant::now();
            let (frame, _) = decode(bytes, Sender::Server, MESSAGE_BYTES)
                .unwrap()
                .unwrap();
            let Some(Message::Text(text)) = from_browser.push(frame).unwrap() else {
                panic!("a whole browser frame is one message");
            };
            observe(&text, &tracker, &pending);
            black_box(encode(&to_frame(&Message::Text(text)), None));
            timings[slot].push(started.elapsed());
        }
    }
    let [command_p95, event_p95, screenshot_p95] = timings.map(|mut samples| p95(&mut samples));
    eprintln!(
        "relay per-frame p95: command {command_p95:?}, event {event_p95:?}, {SCREENSHOT_BYTES}-byte screenshot reply {screenshot_p95:?}"
    );
    for (name, measured) in [
        ("command", command_p95),
        ("event", event_p95),
        ("screenshot reply", screenshot_p95),
    ] {
        assert!(measured < P95_LIMIT, "{name} p95 {measured:?}");
    }
}
