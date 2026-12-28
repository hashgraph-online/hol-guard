//! The person's turn through a real relay: a planted code is typed in the browser and the driver
//! never sees it.

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::frame::Sender;
use crate::handshake::{parse_request, upgrade_response, Request};
use crate::http::read_head;
use crate::message::Message;
use crate::serve::{DeciderFactory, Relay, RelayConfig};
use crate::serve_tests::{http_get, open, read_message, send, HoldOneSite};
use crate::turn::Turn;
use crate::upstream::Upstream;

const CODE: &str = "481-planted-552";

/// A browser the test can speak for, and everything it was sent.
#[derive(Clone, Default)]
pub(crate) struct Page {
    pub(crate) sent: Arc<Mutex<Vec<Value>>>,
    socket: Arc<Mutex<Option<TcpStream>>>,
    /// No page answers what it is asked, but it can still be left.
    mute: Arc<AtomicBool>,
    /// Nor can it be left.
    stuck: Arc<AtomicBool>,
    /// It holds a text that may be the person's own document.
    draft: Arc<AtomicBool>,
    /// Another page opens while it is emptied.
    opens: Arc<AtomicBool>,
    /// Its page shows another document while it is emptied.
    pub(crate) moves: Arc<AtomicBool>,
    /// Emptying a field in one frame fills one in another.
    pub(crate) refills: Arc<AtomicBool>,
    /// The page takes two seconds for a script.
    late: Arc<AtomicBool>,
}

impl Page {
    fn listen(&self) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let page = self.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                page.serve(stream);
            }
        });
        address
    }

    fn serve(&self, mut stream: TcpStream) {
        let Ok(Ok((Request::Upgrade(upgrade), _))) = read_head(&mut stream, parse_request) else {
            return;
        };
        {
            // A test may speak as this page right after the answer, so the socket is there first.
            let mut socket = self.socket.lock().unwrap();
            let _ = stream.write_all(&upgrade_response(&upgrade.key));
            *socket = Some(stream.try_clone().unwrap());
        }
        let mut buf = Vec::new();
        while let Some(Message::Text(text)) = read_message(&mut stream, &mut buf, Sender::Client) {
            let command: Value = serde_json::from_str(&text).unwrap();
            self.sent.lock().unwrap().push(command.clone());
            // This one waits, as a script that waits for the person's typing does.
            if command["params"]["expression"] == "slow" {
                continue;
            }
            let leaves = command["method"] == "Page.navigate" && !self.stuck.load(Ordering::SeqCst);
            if self.mute.load(Ordering::SeqCst) && !leaves {
                // As a browser writes it, with the id first.
                self.write(&format!(
                    r#"{{"id":{},"error":{{"message":"no"}}}}"#,
                    command["id"]
                ));
                continue;
            }
            if command["method"] == "Runtime.callFunctionOn" && self.late.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_secs(2));
            }
            if command["method"] == "Runtime.callFunctionOn"
                && self.opens.swap(false, Ordering::SeqCst)
            {
                let page = json!({"targetId": "P9", "type": "page", "url": "https://shop.example"});
                self.say(json!({"method": "Target.attachedToTarget", "params": {
                    "sessionId": "S9", "targetInfo": page, "waitingForDebugger": false,
                }}));
            }
            if command["method"] == "Page.enable" && self.moves.swap(false, Ordering::SeqCst) {
                self.say(json!({"method": "Page.frameNavigated", "params": {
                    "frame": {"id": "F1", "url": "https://shop.example/code"},
                }}));
            }
            let result = match command["method"].as_str().unwrap_or_default() {
                "Network.getAllCookies" => {
                    let sid = json!({"name": "sid", "value": CODE, "domain": "app.example.com"});
                    json!({"cookies": [sid.clone(), sid]})
                }
                "Page.getFrameTree" => json!({"frameTree": {"frame": {"id": "F1"}}}),
                "Page.createIsolatedWorld" => json!({"executionContextId": 7}),
                "Page.navigate" => json!({"frameId": "F1"}),
                // One part of the page is closed to its own scripts, inside another that is not.
                "DOM.describeNode" => json!({"node": {"children": [{"shadowRoots": [{
                    "shadowRootType": "open", "backendNodeId": 8, "children": [{"shadowRoots": [
                        {"shadowRootType": "closed", "backendNodeId": 9},
                        {"shadowRootType": "user-agent", "backendNodeId": 10},
                    ]}],
                }]}]}}),
                "DOM.resolveNode" => {
                    let node = &command["params"]["backendNodeId"];
                    json!({"object": {"objectId": format!("node-{node}")}})
                }
                "Runtime.evaluate" if command["params"]["expression"] == "document" => {
                    json!({"result": {"objectId": "document"}})
                }
                "Runtime.callFunctionOn"
                    if self.refills.load(Ordering::SeqCst)
                        && command["params"]["arguments"][0]["value"] == "again" =>
                {
                    json!({"result": {"value": "left"}})
                }
                "Runtime.callFunctionOn" if self.draft.load(Ordering::SeqCst) => {
                    json!({"result": {"value": "left"}})
                }
                _ => json!({"result": {"value": "page text"}}),
            };
            self.say(json!({"id": command["id"], "result": result}));
        }
    }

    pub(crate) fn say(&self, message: Value) {
        self.write(&message.to_string());
    }

    fn write(&self, message: &str) {
        let mut socket = self.socket.lock().unwrap();
        let text = Message::Text(message.to_owned());
        send(socket.as_mut().unwrap(), &text, false);
    }

    fn was_sent(&self, method: &str) -> bool {
        (0..200).any(|_| {
            let sent = self
                .sent
                .lock()
                .unwrap()
                .iter()
                .any(|c| c["method"] == method);
            if !sent {
                std::thread::sleep(Duration::from_millis(10));
            }
            sent
        })
    }
}

pub(crate) struct Driver {
    stream: TcpStream,
    buf: Vec<u8>,
    /// Everything the driver ever read.
    read: String,
}

impl Driver {
    pub(crate) fn write(&mut self, id: u64, method: &str, params: Value) {
        let command = json!({"id": id, "method": method, "params": params});
        send(&mut self.stream, &Message::Text(command.to_string()), true);
    }

    fn next(&mut self) -> Value {
        let Some(Message::Text(text)) =
            read_message(&mut self.stream, &mut self.buf, Sender::Server)
        else {
            panic!("the relay closed the socket");
        };
        self.read.push_str(&text);
        serde_json::from_str(&text).unwrap()
    }

    pub(crate) fn ask(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.write(id, method, params);
        self.next()
    }
}

pub(crate) struct Bench {
    pub(crate) page: Page,
    pub(crate) turn: Arc<Turn>,
    pub(crate) driver: Driver,
    listen: String,
    prefix: String,
}

pub(crate) fn bench() -> Bench {
    let page = Page::default();
    let turn = Arc::new(Turn::default());
    let relay = Relay::bind(RelayConfig {
        upstream: Upstream::parse(&format!("http://{}", page.listen())).unwrap(),
        listen_port: 0,
        upstream_header: None,
    })
    .unwrap()
    .taking_turns(turn.clone());
    let listen = relay.local_addr().to_string();
    let prefix = relay
        .endpoint()
        .strip_prefix(&format!("http://{listen}"))
        .unwrap()
        .to_owned();
    let decider: Arc<DeciderFactory> = Arc::new(|| Box::new(HoldOneSite));
    std::thread::spawn(move || relay.serve(decider));
    let (stream, buf) = open(&listen, &format!("{prefix}/devtools/page/P1")).unwrap();
    let driver = Driver {
        stream,
        buf,
        read: String::new(),
    };
    Bench {
        page,
        turn,
        driver,
        listen,
        prefix,
    }
}

fn held(answer: &Value) -> bool {
    answer["error"]["message"] == "Held by HOL Guard: waiting for the person"
}

#[test]
fn a_code_typed_in_the_persons_turn_never_reaches_the_driver() {
    let mut bench = bench();
    let driver = &mut bench.driver;
    let read = driver.ask(1, "Runtime.evaluate", json!({"expression": "text"}));
    assert_eq!(read["result"]["result"]["value"], "page text");
    // Sent before the turn, answered in it.
    driver.write(2, "Runtime.evaluate", json!({"expression": "slow"}));
    driver.write(3, "Runtime.evaluate", json!({"expression": "slow"}));
    driver.ask(4, "Page.enable", json!({}));

    assert!(bench.turn.begin());
    assert!(!bench.turn.begin());
    for (method, params) in [
        ("Page.captureScreenshot", json!({})),
        ("Runtime.evaluate", json!({"expression": "text"})),
        ("Input.insertText", json!({"text": "x"})),
        ("Target.getTargets", json!({})),
        ("Page.navigate", json!({"url": "https://app.example.com/"})),
    ] {
        let answer = driver.ask(5, method, params);
        assert!(held(&answer), "{method}: {answer}");
    }
    assert!(!bench.page.sent.lock().unwrap().iter().any(|c| c["id"] == 5));

    let page = &bench.page;
    page.say(json!({"id": 2, "result": {"result": {"value": CODE}}}));
    assert!(held(&driver.next()));
    for event in [
        json!({"method": "Runtime.consoleAPICalled", "params": {"args": [{"value": CODE}]}}),
        json!({"method": "Network.requestWillBeSent", "params": {"request": {"postData": CODE}}}),
        json!({"method": "Page.screencastFrame", "params": {"data": CODE}}),
        json!({"method": "Page.frameNavigated", "params": {"frame": {
            "id": "F1", "name": CODE, "urlFragment": CODE,
            "url": format!("https://app.example.com/home?code={CODE}#{CODE}")}}}),
        json!({"method": "Target.targetInfoChanged", "params": {"targetInfo": {
            "targetId": "P1", "title": CODE, "type": "page",
            "url": format!("data:text/plain,{CODE}")}}}),
    ] {
        page.say(event);
    }
    // The browser's messages are read in order, so this answer tells that the relay read them all.
    let asked = bench.turn.ask_pages("ready");
    assert_eq!(asked, [Some("page text".to_owned())]);

    assert!(bench.turn.end());
    let moved = driver.next();
    assert_eq!(
        moved["params"]["frame"]["url"],
        "https://app.example.com/home"
    );
    assert_eq!(driver.next()["method"], "Target.targetInfoChanged");
    // Sent before the turn, answered after it: the script may have kept what was typed.
    page.say(json!({"id": 3, "result": {"result": {"value": CODE}}}));
    assert!(held(&driver.next()));
    let read = driver.ask(6, "Runtime.evaluate", json!({"expression": "text"}));
    assert_eq!(read["result"]["result"]["value"], "page text");
    assert!(!driver.read.contains(CODE), "the driver read the code");
}

#[test]
fn a_turn_that_ends_first_empties_the_fields_the_person_filled() {
    let mut bench = bench();
    // The answer tells that the driver's connection is up.
    let ready = json!({"expression": "text"});
    bench.driver.ask(1, "Runtime.evaluate", ready);
    assert!(bench.turn.begin());
    bench.turn.end();
    let sent = bench.page.sent.lock().unwrap();
    let cleared = sent.iter().any(|command| {
        let call = &command["params"];
        let script = call["functionDeclaration"].as_str().unwrap_or_default();
        // Not a note, and with the one part that only Guard can reach.
        let ours = json!([{"value": false}, {"value": 0}, {"value": 0}, {"objectId": "node-9"}]);
        script.contains("node.value = ''") && call["arguments"] == ours
    });
    assert!(cleared);
}

/// A page that does not say its fields are empty may still show the code.
#[test]
fn a_page_that_cannot_be_emptied_is_left_for_an_empty_one() {
    let mut bench = bench();
    let ready = json!({"expression": "text"});
    bench.driver.ask(1, "Runtime.evaluate", ready);
    bench.page.mute.store(true, Ordering::SeqCst);
    assert!(bench.turn.begin());
    bench.turn.end();
    let sent = bench.page.sent.lock().unwrap();
    let left = sent.iter().any(|command| {
        command["method"] == "Page.navigate" && command["params"]["url"] == "about:blank"
    });
    assert!(left);
    drop(sent);
    // The empty page is the agent's again.
    bench.page.mute.store(false, Ordering::SeqCst);
    let next = json!({"expression": "text"});
    let read = bench.driver.ask(2, "Runtime.evaluate", next);
    assert_eq!(read["result"]["result"]["value"], "page text", "{read}");
}

/// Guard does not wipe a text that may be the person's document, and the agent does not see it.
#[test]
fn a_page_with_a_text_of_the_persons_is_left_for_an_empty_one() {
    let mut bench = bench();
    let ready = json!({"expression": "text"});
    bench.driver.ask(1, "Runtime.evaluate", ready);
    bench.page.draft.store(true, Ordering::SeqCst);
    assert!(bench.turn.begin());
    bench.turn.end();
    assert!(bench.page.was_sent("Page.navigate"));
}

/// What someone types before the note is taken would count as the page's own text.
#[test]
fn the_notes_are_taken_before_the_person_is_called() {
    let mut bench = bench();
    let ready = json!({"expression": "text"});
    bench.driver.ask(1, "Runtime.evaluate", ready);
    // A busy page holds the person up for as long as it could take a note, and no longer.
    bench.page.late.store(true, Ordering::SeqCst);
    let begun = Instant::now();
    assert!(bench.turn.begin());
    assert!(begun.elapsed() >= crate::turn_fields::NOTE_WITHIN);
    assert!(begun.elapsed() < Duration::from_secs(2));
}

/// The agent can reach a page that opened during the clean-up, so that one is emptied too.
#[test]
fn a_page_that_opens_while_the_others_are_emptied_is_emptied_too() {
    let mut bench = bench();
    let ready = json!({"expression": "text"});
    bench.driver.ask(1, "Runtime.evaluate", ready);
    assert!(bench.turn.begin());
    bench.page.opens.store(true, Ordering::SeqCst);
    bench.turn.end();
    let sent = bench.page.sent.lock().unwrap();
    assert!(sent
        .iter()
        .any(|one| one["sessionId"] == "S9" && one["method"] == "Runtime.callFunctionOn"));
}

/// A page with more frames than there is time for ends the turn like one that does not answer.
#[test]
fn a_page_that_takes_too_long_is_left_for_an_empty_one() {
    let mut bench = bench();
    let ready = json!({"expression": "text"});
    bench.driver.ask(1, "Runtime.evaluate", ready);
    assert!(bench.turn.begin());
    bench.page.sent.lock().unwrap().clear();
    assert!(bench.turn.end_by(Instant::now()));
    let sent = bench.page.sent.lock().unwrap();
    // The note of what the fields held may still be under way, so other commands can be here too.
    let left = sent.iter().any(|command| {
        command["method"] == "Page.navigate" && command["params"]["url"] == "about:blank"
    });
    assert!(left);
}

/// Nothing says that the code is gone, so the agent does not get this browser back.
#[test]
fn a_page_that_can_be_neither_emptied_nor_left_ends_the_connection() {
    let mut bench = bench();
    let ready = json!({"expression": "text"});
    bench.driver.ask(1, "Runtime.evaluate", ready);
    bench.page.mute.store(true, Ordering::SeqCst);
    bench.page.stuck.store(true, Ordering::SeqCst);
    assert!(bench.turn.begin());
    bench.turn.end();
    let driver = &mut bench.driver;
    let next = read_message(&mut driver.stream, &mut driver.buf, Sender::Server);
    assert!(next.is_none(), "{next:?}");
}

/// Events that come right after a turn wait until the driver heard what it missed.
#[test]
fn the_driver_hears_what_it_missed_first_and_in_order() {
    let mut bench = bench();
    let ready = json!({"expression": "text"});
    bench.driver.ask(1, "Runtime.evaluate", ready);
    assert!(bench.turn.begin());
    let created = |id: u64| json!({"method": "Runtime.executionContextDestroyed", "params": {"executionContextId": id}});
    for id in 0..200 {
        bench.page.say(created(id));
    }
    bench.turn.ask_pages("ready");
    let page = bench.page.clone();
    let live = std::thread::spawn(move || (200..400).for_each(|id| page.say(created(id))));
    assert!(bench.turn.end());
    for id in 0..400 {
        assert_eq!(bench.driver.next()["params"]["executionContextId"], id);
    }
    live.join().unwrap();
}

#[test]
fn a_page_does_not_wait_for_a_driver_that_hears_nothing() {
    let bench = bench();
    assert!(bench.turn.begin());
    bench
        .page
        .say(json!({"method": "Target.attachedToTarget", "params": {
        "sessionId": "S2", "waitingForDebugger": true, "targetInfo": {"targetId": "P2"}}}));
    bench
        .page
        .say(json!({"method": "Fetch.requestPaused", "params": {"requestId": "R1"}}));
    assert!(bench.page.was_sent("Runtime.runIfWaitingForDebugger"));
    assert!(bench.page.was_sent("Fetch.continueRequest"));
}

#[test]
fn guard_reads_the_sign_in_and_the_driver_does_not_hear_of_it() {
    let mut bench = bench();
    bench.driver.ask(1, "Page.enable", json!({}));
    bench.driver.read.clear();
    assert!(bench.turn.begin());
    let (cookies, is_whole) = bench.turn.cookies();
    assert!(is_whole);
    assert_eq!(cookies.len(), 1);
    assert_eq!(cookies[0]["value"], CODE);
    assert!(held(&bench.driver.ask(2, "Page.enable", json!({}))));
    assert!(!bench.driver.read.contains(CODE));
}

#[test]
fn nobody_connects_or_lists_pages_during_a_turn() {
    let bench = bench();
    assert!(bench.turn.begin());
    for path in ["/json/list", "/json/version"] {
        let answer = http_get(&bench.listen, &format!("{}{path}", bench.prefix));
        assert!(answer.starts_with("HTTP/1.1 503"), "{path}: {answer}");
    }
    assert!(open(&bench.listen, &format!("{}/devtools/page/P1", bench.prefix)).is_none());
}

#[test]
fn the_only_page_comes_forward_and_the_driver_does_not_hear_of_it() {
    let mut bench = bench();
    bench.driver.ask(1, "Page.enable", json!({}));
    assert!(bench.turn.begin());
    bench.turn.show(Some("https://app.example.com"));
    let raised = || {
        let sent = bench.page.sent.lock().unwrap();
        sent.iter()
            .filter(|command| command["method"] == "Page.bringToFront")
            .count()
    };
    let started = std::time::Instant::now();
    while raised() == 0 && started.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(raised(), 1);
    // The next thing the driver hears is the answer to its own command.
    assert!(held(&bench.driver.ask(2, "Page.enable", json!({}))));
}
