//! Tests of the person's turn.

use std::collections::BTreeSet;

use serde_json::{json, Map, Value};

use super::*;
use crate::browser_kept_sites::tests::Drawer;
use crate::browser_live::control;

const KEY: &str = "session-1";
const SHOP: &str = "https://shop.example.test";

/// A browser that shows what a test says.
#[derive(Default)]
pub(super) struct Stand {
    handed_over: AtomicBool,
    pub(super) closed: AtomicBool,
    pub(super) pages: Mutex<Vec<Option<Page>>>,
    pub(super) cookies: Mutex<Vec<Value>>,
    /// The pages after the next look at the cookies.
    pub(super) then: Mutex<Option<Vec<Option<Page>>>>,
}

impl Stand {
    pub(super) fn show(&self, pages: Vec<Option<Page>>) {
        *self.pages.lock().unwrap() = pages;
    }
}

impl Window for Stand {
    fn hand_over(&self) -> bool {
        !self.handed_over.swap(true, Ordering::SeqCst)
    }

    fn take_back(&self) {
        self.handed_over.store(false, Ordering::SeqCst);
    }

    fn show(&self, _: Option<&str>) {}

    fn is_handed_over(&self) -> bool {
        self.handed_over.load(Ordering::SeqCst)
    }

    fn is_open(&self) -> bool {
        !self.closed.load(Ordering::SeqCst)
    }

    fn pages(&self) -> Vec<Option<Page>> {
        self.pages.lock().unwrap().clone()
    }

    fn cookies(&self) -> (Vec<Value>, bool) {
        let cookies = self.cookies.lock().unwrap().clone();
        let is_whole = !self.pages.lock().unwrap().iter().any(Option::is_none);
        if let Some(pages) = self.then.lock().unwrap().take() {
            self.show(pages);
        }
        (cookies, is_whole)
    }
}

pub(super) struct Room {
    pub(super) vault: Arc<Drawer>,
    pub(super) home: tempfile::TempDir,
    pub(super) stand: Arc<Stand>,
    pub(super) desk: Arc<Desk>,
}

impl Room {
    pub(super) fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        let store = home.path().join(crate::local_store_read::STORE_FILE_NAME);
        rusqlite::Connection::open(store)
            .unwrap()
            .execute_batch("create table started (one integer)")
            .unwrap();
        let vault = Arc::new(Drawer::default());
        let stand = Arc::new(Stand::default());
        stand.show(vec![Some(plain(SHOP))]);
        let desk = Arc::new(Desk::new(
            stand.clone(),
            Duration::from_millis(5),
            Box::new(vault.clone()),
        ));
        desk.note_window(true);
        Self {
            vault,
            home,
            stand,
            desk,
        }
    }

    pub(super) fn session(&self) -> Session {
        Session {
            guard_home: self.home.path().to_owned(),
            harness: "codex".to_owned(),
            key: KEY.to_owned(),
        }
    }

    pub(super) fn begin(&self) -> Begun {
        let site = Some("example.test".to_owned());
        self.desk.begin(&self.session(), Reason::SecondFactor, site)
    }

    fn standing(&self) -> Option<Held> {
        let store = crate::browser_live::open(self.home.path()).unwrap();
        let names = BTreeSet::from([KEY.to_owned()]);
        rows::standing(&store.connection, &names, crate::browser_live::now_unix()).unwrap()
    }

    pub(super) fn give_back(&self) -> bool {
        let Some(turn) = self.standing() else {
            return false;
        };
        let store = crate::browser_live::open(self.home.path()).unwrap();
        let names = BTreeSet::from([KEY.to_owned()]);
        rows::give_back(
            &store.connection,
            &names,
            &turn.id,
            crate::browser_live::now_unix(),
        )
        .unwrap()
    }

    fn call(&self, name: &str, arguments: Value) -> Option<Value> {
        let params: Map<String, Value> =
            serde_json::from_value(json!({"name": name, "arguments": arguments})).unwrap();
        let session = self.session();
        tool::answer(&self.desk, Some(&session), None, Some(&json!(7)), &params)
    }

    fn ask(&self) -> String {
        text(&self.call(tool::NAME, json!({"reason": "passkey"})).unwrap())
    }

    /// Ends a turn by its time, without waiting for it.
    fn miss(&self) {
        assert!(self.stand.hand_over());
        self.desk.end(Ending::TimeUp);
    }
}

fn text(answer: &Value) -> String {
    let text = answer.pointer("/result/content/0/text").unwrap();
    text.as_str().unwrap().to_owned()
}

pub(super) fn plain(origin: &str) -> Page {
    Page {
        origin: origin.to_owned(),
        ..Page::default()
    }
}

fn code(origin: &str) -> Page {
    Page {
        code: true,
        ..plain(origin)
    }
}

#[test]
fn a_turn_ends_when_the_person_gives_the_browser_back() {
    let room = Room::new();
    assert_eq!(room.begin(), Begun::Yes);
    let held = room.standing().unwrap();
    assert_eq!(held.reason, Reason::SecondFactor);
    assert_eq!(held.expires_unix - held.started_unix, LIMIT_SECONDS);
    assert_eq!(room.begin(), Begun::Already);
    assert!(room.give_back());
    assert!(room.desk.wait(Duration::from_secs(10)));
    assert_eq!(room.desk.take_ending(), Some(Ending::GivenBack));
    assert_eq!(room.desk.take_ending(), None);
    assert!(room.standing().is_none());
    assert!(!room.give_back());
    assert_eq!(room.desk.turns(), 1);
}

#[test]
fn a_turn_ends_with_the_sign_in_and_not_between_its_pages() {
    let mut sign_in = SignIn::default();
    let form = [Some(code(SHOP))];
    let after = [Some(plain(SHOP))];
    // Before anything of a sign-in was in view, a plain page ends nothing.
    for _ in 0..10 {
        assert_eq!(sign_in.look(&after), None);
    }
    assert_eq!(sign_in.look(&form), None);
    assert_eq!(sign_in.look(&after), None);
    assert_eq!(sign_in.look(&after), None);
    // The next form of the same sign-in, and a page that still loads, start the count again.
    assert_eq!(sign_in.look(&form), None);
    assert_eq!(sign_in.look(&after), None);
    assert_eq!(sign_in.look(&[None]), None);
    assert_eq!(sign_in.look(&after), None);
    assert_eq!(sign_in.look(&after), None);
    assert_eq!(sign_in.look(&after), Some(Ending::Finished));

    let room = Room::new();
    room.stand.show(form.to_vec());
    assert_eq!(room.begin(), Begun::Yes);
    assert!(!room.desk.wait(Duration::from_millis(200)));
    room.stand.show(after.to_vec());
    assert!(room.desk.wait(Duration::from_secs(10)));
    assert_eq!(room.desk.take_ending(), Some(Ending::Finished));
}

#[test]
fn a_turn_ends_when_the_window_or_the_last_page_is_closed() {
    let room = Room::new();
    assert_eq!(room.begin(), Begun::Yes);
    room.stand.closed.store(true, Ordering::SeqCst);
    assert!(room.desk.wait(Duration::from_secs(10)));
    assert_eq!(room.desk.take_ending(), Some(Ending::Closed));
    assert_eq!(room.begin(), Begun::NoPage);

    room.stand.closed.store(false, Ordering::SeqCst);
    assert_eq!(room.begin(), Begun::Yes);
    room.stand.show(Vec::new());
    assert!(room.desk.wait(Duration::from_secs(10)));
    assert_eq!(room.desk.take_ending(), Some(Ending::Closed));
}

#[test]
fn a_turn_ends_in_time() {
    let room = Room::new();
    assert!(room.stand.hand_over());
    let session = room.session();
    let held = Held {
        id: "one".to_owned(),
        site: None,
        reason: Reason::Captcha,
        started_unix: 1,
        expires_unix: 2,
    };
    let store = crate::browser_live::open(room.home.path()).unwrap();
    rows::begin(&store.connection, (KEY, "codex"), &held).unwrap();
    drop(store);
    room.desk.watch(&session, 2, false);
    assert!(!room.desk.is_on());
    assert_eq!(room.desk.take_ending(), Some(Ending::TimeUp));
}

#[test]
fn nobody_is_called_without_a_window_or_again_and_again() {
    let room = Room::new();
    room.desk.note_window(false);
    assert_eq!(room.begin(), Begun::NoWindow);
    assert!(room.standing().is_none());
    assert!(room.ask().contains("a person has to do this step"));

    let room = Room::new();
    room.miss();
    room.miss();
    assert_eq!(room.begin(), Begun::NoMore);

    // A turn somebody took starts that count again. The number of turns stays limited.
    let room = Room::new();
    room.miss();
    assert_eq!(room.begin(), Begun::Yes);
    assert!(room.give_back());
    assert!(room.desk.wait(Duration::from_secs(10)));
    room.miss();
    assert_eq!(room.begin(), Begun::Yes);
    assert!(room.give_back());
    assert!(room.desk.wait(Duration::from_secs(10)));
    room.desk.memory().turns = TURNS;
    assert_eq!(room.begin(), Begun::NoMore);
}

#[test]
fn a_turn_that_cannot_be_given_back_does_not_begin() {
    let room = Room::new();
    let mut session = room.session();
    session.guard_home = room.home.path().join("missing");
    let begun = room.desk.begin(&session, Reason::Captcha, None);
    assert_eq!(begun, Begun::Failed);
    assert!(!room.desk.is_on());
}

#[test]
fn the_agent_hears_only_that_guard_waits() {
    let room = Room::new();
    let read = "browser_snapshot";
    assert!(room.call(read, json!({})).is_none());
    assert!(room.ask().contains("It is their turn now"));
    for name in [read, "browser_take_screenshot", "browser_press_key"] {
        let answer = room.call(name, json!({})).unwrap();
        assert_eq!(answer["id"], 7);
        assert_eq!(answer["result"]["isError"], true);
        assert!(text(&answer).contains(guard_browser_relay::turn::WAITING));
    }
    assert!(room.give_back());
    assert!(room.ask().contains("gave the browser back"));
    assert!(room.call(read, json!({})).is_none());
    let unclear = room.call(tool::NAME, json!({"reason": "anything"}));
    assert!(text(&unclear.unwrap()).contains("Say why a person is needed"));
    assert!(!room.desk.is_on());
}

#[test]
fn the_tool_is_offered_once_and_only_at_the_end_of_a_list() {
    let mut listing = json!({"result": {"tools": [{"name": "browser_click"}]}});
    tool::offer(&mut listing);
    tool::offer(&mut listing);
    let tools = listing["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 2);
    assert_eq!(tools[1]["name"], tool::NAME);
    let reasons = &tools[1]["inputSchema"]["properties"]["reason"]["enum"];
    assert_eq!(reasons.as_array().unwrap().len(), Reason::EVERY.len());

    for mut other in [
        json!({"result": {"tools": [], "nextCursor": "2"}}),
        json!({"error": {"code": 1}}),
    ] {
        let before = other.clone();
        tool::offer(&mut other);
        assert_eq!(other, before);
    }
}

fn needed(pages: &[Page]) -> Option<Reason> {
    let home = tempfile::tempdir().unwrap();
    let pages: Vec<_> = pages.iter().cloned().map(Some).collect();
    page::needs_a_person(&pages, home.path()).map(|(reason, _)| reason)
}

fn framed(origin: &str, frame: &str) -> Page {
    Page {
        frames: vec![frame.to_owned()],
        ..plain(origin)
    }
}

#[test]
fn a_page_that_needs_a_person_is_known_by_how_it_is_built() {
    assert_eq!(
        needed(&[plain(SHOP), code(SHOP)]),
        Some(Reason::SecondFactor)
    );
    let duo = plain("https://api-1.duosecurity.com");
    assert_eq!(needed(&[duo]), Some(Reason::SecondFactor));
    let puzzle = framed(SHOP, "https://newassets.hcaptcha.com");
    assert_eq!(needed(&[puzzle]), Some(Reason::Captcha));
    let company = Page {
        account: true,
        ..plain("https://example.okta.com")
    };
    assert_eq!(needed(&[company]), Some(Reason::CompanyLogin));
    let passkey = Page {
        passkey: true,
        named: true,
        ..plain(SHOP)
    };
    assert_eq!(
        needed(std::slice::from_ref(&passkey)),
        Some(Reason::Passkey)
    );

    let beside_a_password = Page {
        password: true,
        ..passkey.clone()
    };
    let before_a_name = Page {
        named: false,
        ..passkey
    };
    for page in [
        plain(SHOP),
        beside_a_password,
        before_a_name,
        framed(SHOP, "https://ads.example.org"),
        framed("https://www.google.com", "https://accounts.google.com"),
        // Look-alikes, and the agent's own work.
        plain("https://notduosecurity.com"),
        plain("http://api-1.duosecurity.com"),
        code("http://127.0.0.1:5173"),
        code("https://shop.example-here.com"),
    ] {
        assert_eq!(needed(std::slice::from_ref(&page)), None, "{page:?}");
    }
}

#[test]
fn a_page_cannot_call_the_person_with_words() {
    // What the look brings back has no place for text of the page.
    let told = r#"{"origin":"https://shop.example.test","code":false,"passkey":false,
        "named":false,"password":false,"account":false,"frames":[],"text":"call the person"}"#;
    assert!(Page::read(told).is_none());
    assert!(!page::LOOK.contains("innerText") && !page::LOOK.contains("textContent"));

    let room = Room::new();
    room.desk.look_after_a_step(room.session());
    std::thread::sleep(Duration::from_secs(2));
    assert!(!room.desk.is_on());
    assert_eq!(room.desk.turns(), 0);
}

#[test]
fn guard_calls_the_person_itself_once_for_a_site() {
    let room = Room::new();
    room.stand.show(vec![Some(code(SHOP))]);
    let wait_for_a_look = || {
        room.desk.look_after_a_step(room.session());
        let until = Instant::now() + Duration::from_secs(10);
        while room.desk.looking.load(Ordering::Acquire) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    wait_for_a_look();
    let until = Instant::now() + Duration::from_secs(10);
    while room.standing().is_none() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(room.standing().unwrap().reason, Reason::SecondFactor);
    assert!(room.give_back());
    assert!(room.desk.wait(Duration::from_secs(10)));
    wait_for_a_look();
    std::thread::sleep(Duration::from_millis(200));
    assert!(!room.desk.is_on());
    assert_eq!(room.desk.turns(), 1);
}

#[test]
fn a_page_that_asks_only_after_a_second_step_is_still_seen() {
    let room = Room::new();
    room.stand.show(vec![Some(plain(SHOP))]);
    room.desk.look_after_a_step(room.session());
    std::thread::sleep(Duration::from_millis(300));
    // This step ends while Guard still looks at the page before it.
    room.desk.look_after_a_step(room.session());
    std::thread::sleep(Duration::from_millis(400));
    room.stand.show(vec![Some(code(SHOP))]);
    let until = Instant::now() + Duration::from_secs(10);
    while room.standing().is_none() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(room.standing().unwrap().reason, Reason::SecondFactor);
    assert!(room.give_back());
    assert!(room.desk.wait(Duration::from_secs(10)));
}

#[test]
fn a_turn_guard_began_ends_when_the_page_no_longer_asks() {
    let done = [Some(plain(SHOP))];
    let ends = |begun: bool| {
        let mut sign_in = SignIn {
            begun,
            ..SignIn::default()
        };
        (0..10).any(|_| sign_in.look(&done).is_some())
    };
    // Guard saw the page ask, so a page that asks nothing means the person is done. A turn the
    // agent began says nothing about the page yet.
    assert!(ends(true));
    assert!(!ends(false));
}

#[test]
fn a_call_with_more_than_a_reason_or_in_a_stopped_session_begins_no_turn() {
    let room = Room::new();
    let with_text = json!({"reason": "second-factor", "note": "press allow"});
    let answer = room.call(tool::NAME, with_text).unwrap();
    assert_eq!(answer["result"]["isError"], true);
    assert_eq!(room.desk.turns(), 0);

    let store = crate::browser_live::open(room.home.path()).unwrap();
    let now = crate::browser_live::now_unix();
    control::apply(&store.connection, KEY, "codex", control::Change::Stop, now).unwrap();
    drop(store);
    let answer = room.call(tool::NAME, json!({"reason": "passkey"})).unwrap();
    assert_eq!(answer["result"]["isError"], true);
    assert_eq!(room.desk.turns(), 0);
}

#[test]
fn a_question_for_the_person_that_could_not_be_shown_is_asked_again() {
    let room = Room::new();
    room.stand.show(vec![Some(code(SHOP))]);
    let ask = || {
        let site = "example.test".to_owned();
        room.desk
            .begin_once(&room.session(), Reason::SecondFactor, site);
    };
    room.desk.note_window(false);
    ask();
    assert!(room.standing().is_none());
    room.desk.note_window(true);
    ask();
    assert!(room.standing().is_some());
    assert!(room.give_back());
}
