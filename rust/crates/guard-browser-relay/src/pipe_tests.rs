//! Several connections over one debugging pipe.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::frame::Sender;
use crate::message::Message;
use crate::pipe::BrowserPipe;
use crate::serve_tests::{read_message, send};
use crate::upstream::STARTED_BROWSER_PATH;

const WAIT: Duration = Duration::from_secs(10);

/// A browser that is reachable only over a pipe. It names its sessions `S1`, `S2` and so on.
pub(crate) struct PipedBrowser {
    pub(crate) pipe: BrowserPipe,
    /// Methods its sessions were sent, in order.
    pub(crate) methods: Arc<Mutex<Vec<String>>>,
    /// Every command, as it arrived.
    commands: Arc<Mutex<Vec<Value>>>,
    writer: Arc<Mutex<Option<std::io::PipeWriter>>>,
}

pub(crate) fn browser() -> PipedBrowser {
    browser_refusing("")
}

/// A browser that answers `refused` with an error.
pub(crate) fn browser_refusing(refused: &'static str) -> PipedBrowser {
    let (commands_in, commands_out) = std::io::pipe().unwrap();
    let (answers_in, answers_out) = std::io::pipe().unwrap();
    let methods = Arc::new(Mutex::new(Vec::new()));
    let commands = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::new(Mutex::new(Some(answers_out)));
    let (seen, all, answers) = (methods.clone(), commands.clone(), writer.clone());
    std::thread::spawn(move || {
        let mut sessions = 0;
        for text in messages(commands_in) {
            let command: Value = serde_json::from_slice(&text).unwrap();
            all.lock().unwrap().push(command.clone());
            let method = command["method"].as_str().unwrap();
            let mut reply = json!({"id": command["id"], "result": {}});
            match method {
                "Target.attachToBrowserTarget" | "Target.attachToTarget" => {
                    sessions += 1;
                    reply["result"] = json!({"sessionId": format!("S{sessions}")});
                }
                "Target.getTargets" if command["sessionId"].is_null() => {
                    reply["result"] = json!({"targetInfos": [
                        {"targetId": "P1", "type": "page", "title": "Docs", "url": "https://docs.example.com/"},
                    ]});
                }
                "Browser.getVersion" if command["sessionId"].is_null() => {
                    reply["result"] = json!({"product": "Fake/1", "protocolVersion": "1.3"});
                }
                _ => {}
            }
            if !command["sessionId"].is_null() {
                seen.lock().unwrap().push(method.to_owned());
                reply["sessionId"] = command["sessionId"].clone();
                if method == refused {
                    reply.as_object_mut().unwrap().remove("result");
                    reply["error"] = json!({"code": -32000, "message": "refused"});
                }
            }
            let mut text = reply.to_string();
            if command["params"]["targetId"] == "CLOSING" {
                // The page closes right after it was attached to.
                let ended = json!({"method": "Target.detachedFromTarget",
                    "params": {"sessionId": reply["result"]["sessionId"]}});
                text = format!("{text}\0{ended}");
            }
            if method != "Test.silent" {
                write(&answers, &text);
            }
        }
    });
    PipedBrowser {
        pipe: BrowserPipe::open(answers_in, commands_out).unwrap(),
        methods,
        commands,
        writer,
    }
}

/// The messages of a pipe, until it ends.
fn messages(mut pipe: impl Read) -> impl Iterator<Item = Vec<u8>> {
    std::iter::from_fn(move || {
        let mut message = Vec::new();
        let mut byte = [0_u8];
        loop {
            match pipe.read(&mut byte) {
                Ok(1) if byte[0] == 0 => return Some(message),
                Ok(1) => message.push(byte[0]),
                _ => return None,
            }
        }
    })
}

fn write(writer: &Mutex<Option<std::io::PipeWriter>>, text: &str) {
    if let Some(pipe) = writer.lock().unwrap().as_mut() {
        let _ = pipe.write_all(&[text.as_bytes(), b"\0"].concat());
    }
}

impl PipedBrowser {
    fn say(&self, text: &str) {
        write(&self.writer, text);
    }

    pub(crate) fn end_session(&self, session: &str) {
        let event =
            json!({"method": "Target.detachedFromTarget", "params": {"sessionId": session}});
        self.say(&event.to_string());
    }

    fn connect(&self, path: &str) -> Driver {
        let stream = self.pipe.connect(path).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        Driver {
            stream,
            buf: Vec::new(),
        }
    }

    fn wait_for(&self, method: &str) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            let commands = self.commands.lock().unwrap().clone();
            if let Some(found) = commands.iter().find(|sent| sent["method"] == method) {
                return found.clone();
            }
            assert!(Instant::now() < deadline, "{method} never arrived");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

struct Driver {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl Driver {
    fn send(&mut self, command: &Value) {
        send(&mut self.stream, &Message::Text(command.to_string()), true);
    }

    fn text(&mut self) -> String {
        match read_message(&mut self.stream, &mut self.buf, Sender::Server) {
            Some(Message::Text(text)) => text,
            other => panic!("expected text, got {other:?}"),
        }
    }

    fn read(&mut self) -> Value {
        serde_json::from_str(&self.text()).unwrap()
    }

    fn ended(&mut self) -> bool {
        // A read that only timed out is an open connection, so it must not count as an end.
        let mut chunk = [0_u8; 4096];
        loop {
            match self.stream.read(&mut chunk) {
                Ok(0) => return true,
                Ok(_) => {}
                Err(error) => {
                    return matches!(
                        error.kind(),
                        ErrorKind::ConnectionReset
                            | ErrorKind::ConnectionAborted
                            | ErrorKind::BrokenPipe
                    )
                }
            }
        }
    }
}

#[test]
fn two_connections_use_the_same_ids_and_see_only_their_own_answers() {
    let browser = browser();
    let (mut one, mut two) = (
        browser.connect(STARTED_BROWSER_PATH),
        browser.connect(STARTED_BROWSER_PATH),
    );
    one.send(&json!({"id": 7, "method": "Test.one"}));
    two.send(&json!({"id": 7, "method": "Test.two"}));
    assert_eq!(one.read(), json!({"id": 7, "result": {}}));
    assert_eq!(two.read(), json!({"id": 7, "result": {}}));
    assert_eq!(browser.wait_for("Test.one")["sessionId"], "S1");
    assert_eq!(browser.wait_for("Test.two")["sessionId"], "S2");
    // An event of one session reaches that connection alone, without the session a socket
    // would never name.
    browser.say(r#"{"method":"Test.event","params":{},"sessionId":"S2"}"#);
    assert_eq!(two.read(), json!({"method": "Test.event", "params": {}}));
    one.send(&json!({"id": 8, "method": "Test.next"}));
    assert_eq!(one.read()["id"], 8);
}

#[test]
fn a_tab_belongs_to_the_connection_it_was_attached_for() {
    let browser = browser();
    let (mut one, mut two) = (
        browser.connect(STARTED_BROWSER_PATH),
        browser.connect(STARTED_BROWSER_PATH),
    );
    let attached = json!({
        "method": "Target.attachedToTarget",
        "params": {"sessionId": "TAB", "targetInfo": {"targetId": "P1"}},
        "sessionId": "S1",
    });
    browser.say(&attached.to_string());
    assert_eq!(one.read()["params"]["sessionId"], "TAB");
    // Half of a surrogate pair reaches the driver as the browser wrote it.
    browser.say(r#"{"method":"Test.title","params":{"title":"\ud83d"},"sessionId":"TAB"}"#);
    assert_eq!(
        one.text(),
        r#"{"method":"Test.title","params":{"title":"\ud83d"},"sessionId":"TAB"}"#
    );
    // The other connection cannot use the tab's session, nor the first connection's.
    for session in ["TAB", "S1", "nobody"] {
        two.send(&json!({"id": 3, "method": "Test.stolen", "sessionId": session}));
        let refused = two.read();
        assert_eq!(refused["id"], 3);
        assert_eq!(refused["error"]["code"], -32001);
    }
    one.send(&json!({"id": 4, "method": "Test.tab", "sessionId": "TAB"}));
    assert_eq!(
        one.read(),
        json!({"id": 4, "result": {}, "sessionId": "TAB"})
    );
    assert!(!browser
        .methods
        .lock()
        .unwrap()
        .contains(&"Test.stolen".to_owned()));
}

#[test]
fn a_closed_connection_ends_its_session_and_leaves_the_other_alone() {
    let browser = browser();
    let one = browser.connect(STARTED_BROWSER_PATH);
    let mut two = browser.connect(STARTED_BROWSER_PATH);
    let _ = one.stream.shutdown(std::net::Shutdown::Both);
    drop(one);
    let detached = browser.wait_for("Target.detachFromTarget");
    assert_eq!(detached["params"]["sessionId"], "S1");
    two.send(&json!({"id": 1, "method": "Test.after"}));
    assert_eq!(two.read()["id"], 1);
}

#[test]
fn a_session_the_browser_ends_closes_its_connection() {
    let browser = browser();
    let mut one = browser.connect("/devtools/page/P1");
    let mut two = browser.connect(STARTED_BROWSER_PATH);
    assert_eq!(
        browser.wait_for("Target.attachToTarget")["params"],
        json!({"targetId": "P1", "flatten": true})
    );
    browser.end_session("S1");
    assert!(one.ended());
    two.send(&json!({"id": 1, "method": "Test.after"}));
    assert_eq!(two.read()["id"], 1);
}

#[test]
fn a_page_that_closes_while_it_is_opened_leaves_no_open_connection() {
    let browser = browser();
    for _ in 0..20 {
        // The end may arrive before the connection exists or just after.
        if let Ok(stream) = browser.pipe.connect("/devtools/page/CLOSING") {
            stream.set_read_timeout(Some(WAIT)).unwrap();
            let buf = Vec::new();
            assert!(Driver { stream, buf }.ended());
        }
    }
    assert!(browser.pipe.connect(STARTED_BROWSER_PATH).is_ok());
}

#[test]
fn a_browser_that_goes_away_ends_every_connection_and_wait() {
    let browser = browser();
    let mut one = browser.connect(STARTED_BROWSER_PATH);
    one.send(&json!({"id": 1, "method": "Test.silent"}));
    browser.wait_for("Test.silent");
    *browser.writer.lock().unwrap() = None;
    assert!(one.ended());
    let deadline = Instant::now() + WAIT;
    while browser.pipe.wait_ready(WAIT).is_ok() {
        assert!(Instant::now() < deadline);
    }
    assert!(browser.pipe.connect(STARTED_BROWSER_PATH).is_err());
}

#[test]
fn a_socket_the_browser_does_not_have_is_refused() {
    let browser = browser();
    assert!(browser.pipe.connect("/devtools/browser/other").is_err());
}
