//! The page gate against a scripted browser on loopback (BPN-T058). The messages are the ones
//! Chrome sends (ADR 0026 section 1).

use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::{json, Value};

use crate::command::{CommandFacts, RelayDecider, RelayDecision};
use crate::frame::Sender;
use crate::message::Message;
use crate::page_gate::FormBody;
use crate::page_gate::{Gated, PageGate, PageLoad};
use crate::serve_tests::{read_message, send};

const READ_SITE: &str = "https://docs.example.com/";
const OTHER_SITE: &str = "https://bank.example.com/pay";

/// The browser's side of the gate's connection.
struct Chrome {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl Chrome {
    fn read(&mut self) -> Option<Value> {
        match read_message(&mut self.stream, &mut self.buf, Sender::Client)? {
            Message::Text(text) => Some(serde_json::from_str(&text).unwrap()),
            _ => None,
        }
    }

    /// The next command, which must be `method`.
    fn expect(&mut self, method: &str) -> Value {
        let command = self.read().expect("the gate closed its connection");
        assert_eq!(command["method"], method, "{command}");
        command
    }

    fn say(&mut self, message: Value) {
        send(&mut self.stream, &Message::Text(message.to_string()), false);
    }

    fn accept(&mut self, command: &Value) {
        self.say(json!({"id": command["id"], "result": {}}));
    }

    fn refuse(&mut self, command: &Value) {
        self.say(json!({"id": command["id"], "error": {"code": -32000, "message": "no"}}));
    }

    fn tab(&mut self, target: &str, halted: bool) {
        self.say(json!({"method": "Target.attachedToTarget", "params": {
            "sessionId": format!("S-{target}"),
            "targetInfo": {"targetId": target, "type": "page", "url": "about:blank"},
            "waitingForDebugger": halted,
        }}));
    }

    fn load(&mut self, target: &str, frame: &str, url: &str) {
        self.say(paused(target, frame, json!({"url": url, "method": "GET"})));
    }
}

fn paused(target: &str, frame: &str, request: Value) -> Value {
    json!({"method": "Fetch.requestPaused", "sessionId": format!("S-{target}"), "params": {
        "requestId": "R1", "frameId": frame, "resourceType": "Document", "request": request,
    }})
}

/// Forwards loads of [`READ_SITE`] and keeps every load it was asked about.
struct OneSite {
    asked: Arc<Mutex<Vec<PageLoad>>>,
    /// The sign-in kept for any site.
    cookies: Vec<Value>,
}

impl RelayDecider for OneSite {
    fn decide(&mut self, _: &CommandFacts) -> RelayDecision {
        RelayDecision::Forward
    }

    fn page_load(&mut self, load: &PageLoad) -> RelayDecision {
        self.asked.lock().unwrap().push(load.clone());
        if load.url == READ_SITE {
            RelayDecision::Forward
        } else {
            RelayDecision::Hold {
                reason: "ask first".to_owned(),
            }
        }
    }

    fn sign_in_for(&mut self, _: &PageLoad) -> Vec<Value> {
        self.cookies.clone()
    }
}

struct Running {
    chrome: Chrome,
    asked: Arc<Mutex<Vec<PageLoad>>>,
    gate: JoinHandle<bool>,
}

/// A gate attaching on its own thread. The thread answers whether it attached.
fn attaching() -> Running {
    attaching_with(None, Vec::new())
}

/// [`attaching`], first sending downloads to the holding folder `downloads` names. `cookies` are the
/// kept sign-in.
fn attaching_with(downloads: Option<Value>, cookies: Vec<Value>) -> Running {
    attaching_within(Duration::from_secs(10), downloads, cookies)
}

/// [`attaching_with`], where the browser has `limit` for each answer while the gate attaches.
fn attaching_within(limit: Duration, downloads: Option<Value>, cookies: Vec<Value>) -> Running {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (theirs, _) = listener.accept().unwrap();
    ours.set_read_timeout(Some(limit)).unwrap();
    theirs
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let mut decider = OneSite {
        asked: asked.clone(),
        cookies,
    };
    let gate = std::thread::spawn(move || {
        let Some(gate) = PageGate::attach(ours, Vec::new(), downloads) else {
            return false;
        };
        gate.run(&mut decider);
        true
    });
    let chrome = Chrome {
        stream: theirs,
        buf: Vec::new(),
    };
    Running {
        chrome,
        asked,
        gate,
    }
}

/// A gate that covers one open tab, `T1`.
fn attached() -> Running {
    covering(attaching())
}

fn covering(mut running: Running) -> Running {
    let chrome = &mut running.chrome;
    let listing = chrome.expect("Target.setAutoAttach");
    chrome.tab("T1", false);
    chrome.accept(&listing);
    let pause = chrome.expect("Fetch.enable");
    chrome.accept(&pause);
    running
}

#[test]
fn it_attaches_to_open_tabs_and_pauses_their_document_requests() {
    let mut running = attaching();
    let chrome = &mut running.chrome;
    let listing = chrome.expect("Target.setAutoAttach");
    assert_eq!(listing["params"]["autoAttach"], true);
    assert_eq!(listing["params"]["waitForDebuggerOnStart"], true);
    assert_eq!(listing["params"]["flatten"], true);
    chrome.tab("T1", false);
    chrome.accept(&listing);
    let pause = chrome.expect("Fetch.enable");
    assert_eq!(pause["sessionId"], "S-T1");
    assert_eq!(
        pause["params"]["patterns"],
        json!([{"resourceType": "Document", "requestStage": "Request"}])
    );
    chrome.accept(&pause);
    // A tab that was already running is not told to run.
    chrome.load("T1", "T1", READ_SITE);
    chrome.expect("Fetch.continueRequest");
    chrome.stream.shutdown(Shutdown::Both).unwrap();
    assert!(running.gate.join().unwrap());
}

#[test]
fn a_new_tab_stays_halted_until_its_loads_are_paused() {
    let mut running = attached();
    let chrome = &mut running.chrome;
    chrome.tab("T2", true);
    let pause = chrome.expect("Fetch.enable");
    assert_eq!(pause["sessionId"], "S-T2");
    chrome.accept(&pause);
    let go = chrome.expect("Runtime.runIfWaitingForDebugger");
    assert_eq!(go["sessionId"], "S-T2");

    // One whose pause is refused is never told to run: the next command is for the next load.
    chrome.tab("T3", true);
    let pause = chrome.expect("Fetch.enable");
    chrome.refuse(&pause);
    chrome.load("T2", "T2", READ_SITE);
    chrome.expect("Fetch.continueRequest");
}

#[test]
fn a_top_level_load_is_continued_or_failed_and_a_frame_is_left_alone() {
    let mut running = attached();
    let chrome = &mut running.chrome;
    chrome.load("T1", "T1", READ_SITE);
    let sent = chrome.expect("Fetch.continueRequest");
    assert_eq!(sent["sessionId"], "S-T1");
    assert_eq!(sent["params"], json!({"requestId": "R1"}));
    chrome.load("T1", "T1", OTHER_SITE);
    let failed = chrome.expect("Fetch.failRequest");
    assert_eq!(
        failed["params"],
        json!({"requestId": "R1", "errorReason": "BlockedByClient"})
    );
    chrome.load("T1", "F9", OTHER_SITE);
    chrome.expect("Fetch.continueRequest");
    let asked: Vec<String> = running
        .asked
        .lock()
        .unwrap()
        .iter()
        .map(|load| load.url.clone())
        .collect();
    assert_eq!(asked, [READ_SITE, OTHER_SITE]);
}

#[test]
fn a_page_that_stays_quiet_longer_than_the_attach_limit_keeps_its_gate() {
    let limit = Duration::from_millis(1500);
    let mut running = covering(attaching_within(limit, None, Vec::new()));
    std::thread::sleep(limit * 2);
    running.chrome.load("T1", "T1", READ_SITE);
    running.chrome.expect("Fetch.continueRequest");
}

#[test]
fn a_kept_sign_in_is_put_back_before_its_page_loads_and_for_no_other_load() {
    let kept = ["a", "b"].map(|name| json!({"name": name, "domain": "docs.example.com"}));
    let mut running = covering(attaching_with(None, kept.to_vec()));
    let chrome = &mut running.chrome;
    chrome.load("T1", "T1", OTHER_SITE);
    chrome.expect("Fetch.failRequest");
    chrome.load("T1", "F9", READ_SITE);
    chrome.expect("Fetch.continueRequest");
    chrome.load("T1", "T1", READ_SITE);
    for cookie in &kept {
        let set = chrome.expect("Network.setCookie");
        assert_eq!(set["sessionId"], "S-T1");
        assert_eq!(&set["params"], cookie);
        chrome.accept(&set);
    }
    chrome.expect("Fetch.continueRequest");
    // The page still loads when the browser takes no cookie.
    chrome.load("T1", "T1", READ_SITE);
    for _ in &kept {
        let set = chrome.expect("Network.setCookie");
        chrome.refuse(&set);
    }
    chrome.expect("Fetch.continueRequest");
}

#[test]
fn a_load_says_which_private_context_its_tab_is_in() {
    let mut running = attached();
    let chrome = &mut running.chrome;
    chrome.say(json!({"method": "Target.attachedToTarget", "params": {
        "sessionId": "S-T2", "waitingForDebugger": false,
        "targetInfo": {"targetId": "T2", "type": "page", "url": "about:blank",
            "browserContextId": "C2"},
    }}));
    let pause = chrome.expect("Fetch.enable");
    chrome.accept(&pause);
    for target in ["T1", "T2"] {
        chrome.load(target, target, READ_SITE);
        chrome.expect("Fetch.continueRequest");
    }
    let asked = running.asked.lock().unwrap();
    let contexts: Vec<&str> = asked.iter().map(|load| load.context.as_str()).collect();
    assert_eq!(contexts, ["", "C2"]);
}

#[test]
fn a_form_post_and_a_redirect_hop_say_what_they_are() {
    let mut running = attached();
    let chrome = &mut running.chrome;
    let request = json!({"url": OTHER_SITE, "method": "POST", "hasPostData": true});
    chrome.say(paused("T1", "T1", request));
    chrome.expect("Fetch.failRequest");
    let mut hop = paused("T1", "T1", json!({"url": OTHER_SITE, "method": "GET"}));
    hop["params"]["redirectedRequestId"] = json!("R0");
    chrome.say(hop);
    chrome.expect("Fetch.failRequest");
    let asked = running.asked.lock().unwrap();
    assert_eq!(
        (asked[0].method.as_str(), asked[0].redirected),
        ("POST", false)
    );
    assert_eq!(
        (asked[1].method.as_str(), asked[1].redirected),
        ("GET", true)
    );
}

#[test]
fn a_load_nobody_can_place_is_failed() {
    let mut running = attached();
    let chrome = &mut running.chrome;
    chrome.load("unknown", "unknown", READ_SITE);
    chrome.expect("Fetch.failRequest");
    let mut nameless = paused("T1", "T1", json!({"url": READ_SITE}));
    nameless["params"]
        .as_object_mut()
        .unwrap()
        .remove("frameId");
    chrome.say(nameless);
    chrome.expect("Fetch.failRequest");
    assert!(running.asked.lock().unwrap().is_empty());
}

#[test]
fn it_does_not_attach_when_an_open_tab_cannot_be_covered() {
    let mut running = attaching();
    let chrome = &mut running.chrome;
    let listing = chrome.expect("Target.setAutoAttach");
    chrome.tab("T1", false);
    chrome.accept(&listing);
    let pause = chrome.expect("Fetch.enable");
    chrome.refuse(&pause);
    assert!(!running.gate.join().unwrap());

    // A tab halted while the gate attaches is not covered either when its pause is refused.
    let mut running = attaching();
    let chrome = &mut running.chrome;
    let listing = chrome.expect("Target.setAutoAttach");
    chrome.tab("T1", true);
    chrome.accept(&listing);
    let pause = chrome.expect("Fetch.enable");
    chrome.refuse(&pause);
    assert!(!running.gate.join().unwrap());

    let mut running = attaching();
    let listing = running.chrome.expect("Target.setAutoAttach");
    running.chrome.refuse(&listing);
    assert!(!running.gate.join().unwrap());
}

#[test]
fn a_load_that_starts_while_it_attaches_is_failed() {
    let mut running = attaching();
    let chrome = &mut running.chrome;
    let listing = chrome.expect("Target.setAutoAttach");
    chrome.tab("T1", false);
    let pause = chrome.expect("Fetch.enable");
    chrome.load("T1", "T1", READ_SITE);
    chrome.expect("Fetch.failRequest");
    chrome.accept(&pause);
    chrome.accept(&listing);
    chrome.load("T1", "T1", READ_SITE);
    chrome.expect("Fetch.continueRequest");
}

#[test]
fn a_driver_may_open_only_a_blank_tab() {
    let mut gated = Gated(Box::new(OneSite {
        asked: Arc::default(),
        cookies: Vec::new(),
    }));
    let facts = |method: &str, url: Option<&str>| CommandFacts {
        method: method.to_owned(),
        site: None,
        url_bearing: true,
        destination: url.map(str::to_owned),
        script_hashes: Vec::new(),
        params_digest: String::new(),
        page_site: None,
        input_release: false,
        error_page: false,
        moving: None,
    };
    let create = "Target.createTarget";
    assert_eq!(
        gated.decide(&facts(create, Some("about:blank"))),
        RelayDecision::Forward
    );
    for url in [Some(READ_SITE), Some(OTHER_SITE), None] {
        assert!(matches!(
            gated.decide(&facts(create, url)),
            RelayDecision::Hold { .. }
        ));
    }
    assert_eq!(
        gated.decide(&facts("Page.navigate", Some(READ_SITE))),
        RelayDecision::Forward
    );
}

#[test]
fn a_form_load_names_the_site_that_sent_it() {
    for (header, source) in [
        (
            json!({"Origin": "https://docs.example.com"}),
            Some("https://docs.example.com"),
        ),
        (
            json!({"origin": "https://docs.example.com"}),
            Some("https://docs.example.com"),
        ),
        (json!({"Origin": "null"}), None),
        (json!({}), None),
    ] {
        let mut running = attached();
        let chrome = &mut running.chrome;
        let request = json!({"url": OTHER_SITE, "method": "POST", "headers": header});
        chrome.say(paused("T1", "T1", request));
        chrome.expect("Fetch.failRequest");
        let asked = running.asked.lock().unwrap().clone();
        assert_eq!(asked[0].source.as_deref(), source, "{header}");
        chrome.stream.shutdown(Shutdown::Both).unwrap();
        running.gate.join().unwrap();
    }
}

#[test]
fn a_load_reads_as_the_navigation_that_asks_for_it() {
    let load = |method: &str| PageLoad {
        url: OTHER_SITE.to_owned(),
        method: method.to_owned(),
        source: None,
        redirected: false,
        context: String::new(),
        body: FormBody::Nothing,
    };
    let get = load("GET").facts();
    assert_eq!(get.method, "Page.navigate");
    assert_eq!(get.site.as_deref(), Some("https://bank.example.com"));
    assert_eq!(get.destination.as_deref(), Some(OTHER_SITE));
    assert!(get.url_bearing);
    assert_ne!(get.params_digest, load("POST").facts().params_digest);
}

/// BPN-T062: the gate sends downloads to the holding folder before anything else, so the driver's
/// own choice, which the relay rewrites, can never be the first. A browser that refuses it gets no
/// gate, and so no driver.
#[test]
fn downloads_go_to_the_holding_folder_before_the_gate_attaches() {
    let behavior =
        json!({"behavior": "allowAndName", "downloadPath": "/held", "eventsEnabled": true});
    let mut running = attaching_with(Some(behavior.clone()), Vec::new());
    let chrome = &mut running.chrome;
    let holding = chrome.expect("Browser.setDownloadBehavior");
    assert_eq!(holding["params"], behavior);
    let listing = chrome.expect("Target.setAutoAttach");
    chrome.accept(&listing);
    chrome.accept(&holding);
    chrome.stream.shutdown(Shutdown::Both).unwrap();
    assert!(running.gate.join().unwrap());

    let mut running = attaching_with(Some(behavior), Vec::new());
    let chrome = &mut running.chrome;
    let holding = chrome.expect("Browser.setDownloadBehavior");
    let listing = chrome.expect("Target.setAutoAttach");
    chrome.accept(&listing);
    chrome.refuse(&holding);
    assert!(!running.gate.join().unwrap());
}

#[test]
fn a_form_body_is_read_and_never_printed() {
    let body = |request: Value| FormBody::of(&json!({ "request": request }));
    let sent = body(json!({"hasPostData": true, "postData": "code=synthetic-one"}));
    assert_eq!(sent, FormBody::Text("code=synthetic-one".to_owned()));
    assert_eq!(format!("{sent:?}"), "Text");
    assert_eq!(body(json!({"hasPostData": true})), FormBody::Unread);
    assert_eq!(body(json!({"method": "GET"})), FormBody::Nothing);
}
