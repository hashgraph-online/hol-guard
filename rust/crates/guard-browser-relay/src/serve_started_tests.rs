//! A browser the relay starts itself, on the first driver connection.

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::frame::Sender;
use crate::message::Message;
use crate::pipe::BrowserPipe;
use crate::pipe_tests::{browser, browser_refusing, PipedBrowser};
use crate::serve::{DeciderFactory, Relay};
use crate::serve_tests::{command, http_get, open, open_when_free, read_message, HoldOneSite};
use crate::upstream::{StartedBrowser, STARTED_BROWSER_PATH};

/// Counts starts and stops; `pipe` is `None` for a browser that cannot start.
struct Fake {
    pipe: Option<BrowserPipe>,
    starts: AtomicUsize,
    stops: AtomicUsize,
}

impl Fake {
    fn new(pipe: Option<BrowserPipe>) -> Arc<Self> {
        Arc::new(Self {
            pipe,
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
        })
    }

    fn starts(&self) -> usize {
        self.starts.load(Ordering::SeqCst)
    }

    fn wait_for_stops(&self, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.stops.load(Ordering::SeqCst) < count {
            assert!(Instant::now() < deadline, "the browser was never stopped");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl StartedBrowser for Fake {
    fn start(&self) -> io::Result<BrowserPipe> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        self.pipe
            .clone()
            .ok_or_else(|| io::Error::other("no browser"))
    }

    fn finished(&self) {
        self.stops.fetch_add(1, Ordering::SeqCst);
    }
}

/// The relay's listen address and capability prefix.
fn relay(fake: &Arc<Fake>) -> (String, String) {
    let relay = Relay::bind_started(fake.clone()).unwrap();
    let listen = relay.local_addr().to_string();
    let prefix = relay
        .endpoint()
        .strip_prefix(&format!("http://{listen}"))
        .unwrap()
        .to_owned();
    let decider: Arc<DeciderFactory> = Arc::new(|| Box::new(HoldOneSite));
    std::thread::spawn(move || relay.serve(decider));
    (listen, prefix)
}

#[test]
fn nothing_starts_until_a_driver_connects_and_it_stops_when_the_driver_leaves() {
    let running = browser();
    let fake = Fake::new(Some(running.pipe.clone()));
    let (listen, prefix) = relay(&fake);
    assert_eq!(fake.starts(), 0);

    let path = format!("{prefix}{STARTED_BROWSER_PATH}");
    let (mut stream, mut buf) = open(&listen, &path).unwrap();
    let reply = command(
        &mut stream,
        &mut buf,
        json!({"id": 1, "method": "Browser.getVersion"}),
    );
    assert_eq!(reply["result"], json!({}));
    assert_eq!(fake.starts(), 1);
    // Guard attaches its page gate before the driver's first command is read.
    assert_eq!(
        *running.methods.lock().unwrap(),
        ["Target.setAutoAttach", "Browser.getVersion"]
    );
    drop(stream);
    fake.wait_for_stops(1);

    // A driver that closed its browser and needs one again gets a new one.
    let (stream, _) = open_when_free(&listen, &path);
    assert_eq!(fake.starts(), 2);
    drop(stream);
    fake.wait_for_stops(2);
}

#[test]
fn a_driver_that_asks_for_the_socket_first_learns_the_relays_own() {
    let running = browser();
    let fake = Fake::new(Some(running.pipe.clone()));
    let (listen, prefix) = relay(&fake);
    let answer = http_get(&listen, &format!("{prefix}/json/version"));
    let body: Value = serde_json::from_str(answer.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(
        body["webSocketDebuggerUrl"],
        format!("ws://{listen}{prefix}{STARTED_BROWSER_PATH}")
    );
    assert!(open(&listen, &format!("{prefix}{STARTED_BROWSER_PATH}")).is_some());
    assert!(open(&listen, &format!("{prefix}/devtools/browser/other")).is_none());
}

#[test]
fn the_driver_is_cut_off_when_the_page_gate_ends() {
    let running = browser();
    let fake = Fake::new(Some(running.pipe.clone()));
    let (listen, prefix) = relay(&fake);
    let path = format!("{prefix}{STARTED_BROWSER_PATH}");
    let (mut stream, mut buf) = open(&listen, &path).unwrap();
    // The browser's second session is the gate's.
    running.end_session("S2");
    while let Some(message) = read_message(&mut stream, &mut buf, Sender::Server) {
        assert!(matches!(message, Message::Close(_)), "{message:?}");
    }
    // A driver closes its end once cut off; the relay waits for that on Windows.
    drop(stream);
    fake.wait_for_stops(1);
}

#[test]
fn a_browser_the_page_gate_cannot_attach_to_refuses_the_driver() {
    let running = browser_refusing("Target.setAutoAttach");
    let fake = Fake::new(Some(running.pipe.clone()));
    let (listen, prefix) = relay(&fake);
    assert!(open(&listen, &format!("{prefix}{STARTED_BROWSER_PATH}")).is_none());
    // The browser is stopped again and never saw a command from the driver.
    fake.wait_for_stops(1);
    assert_eq!(*running.methods.lock().unwrap(), ["Target.setAutoAttach"]);
}

/// A page's own socket, as the discovery list names it.
#[test]
fn a_driver_can_open_a_page_the_browser_lists() {
    let running: PipedBrowser = browser();
    let fake = Fake::new(Some(running.pipe.clone()));
    let (listen, prefix) = relay(&fake);
    let list = http_get(&listen, &format!("{prefix}/json/list"));
    let path = format!("{prefix}/devtools/page/P1");
    assert!(list.contains(&format!("ws://{listen}{path}")), "{list}");
    let (mut stream, mut buf) = open(&listen, &path).unwrap();
    let reply = command(
        &mut stream,
        &mut buf,
        json!({"id": 1, "method": "Page.enable"}),
    );
    assert_eq!(reply, json!({"id": 1, "result": {}}));
}

#[test]
fn a_driver_cannot_open_a_tab_on_an_address() {
    let running = browser();
    let fake = Fake::new(Some(running.pipe.clone()));
    let (listen, prefix) = relay(&fake);
    let path = format!("{prefix}{STARTED_BROWSER_PATH}");
    let (mut stream, mut buf) = open(&listen, &path).unwrap();
    let mut create = |id: u64, url: &str| {
        let params = json!({"url": url});
        command(
            &mut stream,
            &mut buf,
            json!({"id": id, "method": "Target.createTarget", "params": params}),
        )
    };
    let held = create(1, "https://docs.example.com/");
    assert_eq!(
        held["error"]["message"],
        "Held by HOL Guard: open a blank tab first, then go to the address"
    );
    assert_eq!(create(2, "about:blank")["result"], json!({}));
}

#[test]
fn a_browser_that_cannot_start_refuses_the_driver() {
    let fake = Fake::new(None);
    let (listen, prefix) = relay(&fake);
    let answer = http_get(&listen, &format!("{prefix}/json/version"));
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    assert!(open(&listen, &format!("{prefix}{STARTED_BROWSER_PATH}")).is_none());
    // The slot is free again: the next driver is refused for the same reason, not for a conflict.
    fake.wait_for_stops(1);
    assert!(open(&listen, &format!("{prefix}{STARTED_BROWSER_PATH}")).is_none());
    fake.wait_for_stops(2);
}

#[test]
fn a_caller_without_the_capability_cannot_start_a_browser() {
    let fake = Fake::new(None);
    let (listen, _) = relay(&fake);
    assert!(http_get(&listen, "/json/version").starts_with("HTTP/1.1 404"));
    assert!(open(&listen, STARTED_BROWSER_PATH).is_none());
    assert_eq!(fake.starts(), 0);
}

#[test]
fn a_closed_relay_frees_its_port_and_drops_the_open_driver() {
    let running = browser();
    let fake = Fake::new(Some(running.pipe.clone()));
    let relay = Relay::bind_started(fake.clone()).unwrap();
    let listen = relay.local_addr();
    let path = format!(
        "{}{STARTED_BROWSER_PATH}",
        relay
            .endpoint()
            .strip_prefix(&format!("http://{listen}"))
            .unwrap()
    );
    let closer = relay.closer();
    let decider: Arc<DeciderFactory> = Arc::new(|| Box::new(HoldOneSite));
    let serving = std::thread::spawn(move || relay.serve(decider));
    let (_stream, _) = open(&listen.to_string(), &path).unwrap();
    assert_eq!(fake.starts(), 1);

    closer.close();
    assert!(serving.join().unwrap().is_ok());
    assert!(std::net::TcpStream::connect(listen).is_err());
    // The driver never hung up: closing the relay ended its connection and its browser.
    fake.wait_for_stops(1);
}
