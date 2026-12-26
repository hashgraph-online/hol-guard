//! The person's turn through a real relay: a planted code is typed in the browser and the driver
//! never sees it.

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
struct Page {
    sent: Arc<Mutex<Vec<Value>>>,
    socket: Arc<Mutex<Option<TcpStream>>>,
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
        let _ = stream.write_all(&upgrade_response(&upgrade.key));
        *self.socket.lock().unwrap() = Some(stream.try_clone().unwrap());
        let mut buf = Vec::new();
        while let Some(Message::Text(text)) = read_message(&mut stream, &mut buf, Sender::Client) {
            let command: Value = serde_json::from_str(&text).unwrap();
            self.sent.lock().unwrap().push(command.clone());
            // This one waits, as a script that waits for the person's typing does.
            if command["params"]["expression"] == "slow" {
                continue;
            }
            self.say(json!({"id": command["id"], "result": {"result": {"value": "page text"}}}));
        }
    }

    fn say(&self, message: Value) {
        let mut socket = self.socket.lock().unwrap();
        let text = Message::Text(message.to_string());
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

struct Driver {
    stream: TcpStream,
    buf: Vec<u8>,
    /// Everything the driver ever read.
    read: String,
}

impl Driver {
    fn write(&mut self, id: u64, method: &str, params: Value) {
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

    fn ask(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.write(id, method, params);
        self.next()
    }
}

struct Bench {
    page: Page,
    turn: Arc<Turn>,
    driver: Driver,
    listen: String,
    prefix: String,
}

fn bench() -> Bench {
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
    let bench = bench();
    assert!(bench.turn.begin());
    bench.turn.end();
    let sent = bench.page.sent.lock().unwrap();
    let cleared = sent.iter().any(|command| {
        let script = command["params"]["expression"].as_str().unwrap_or_default();
        script.contains("node.value = ''")
    });
    assert!(cleared);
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
fn nobody_connects_or_lists_pages_during_a_turn() {
    let bench = bench();
    assert!(bench.turn.begin());
    for path in ["/json/list", "/json/version"] {
        let answer = http_get(&bench.listen, &format!("{}{path}", bench.prefix));
        assert!(answer.starts_with("HTTP/1.1 503"), "{path}: {answer}");
    }
    assert!(open(&bench.listen, &format!("{}/devtools/page/P1", bench.prefix)).is_none());
}
