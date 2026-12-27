//! The person's turn (SBP-T062): while it lasts, a driver learns nothing from the browser.
//!
//! The connection stays open, since closing it would close a browser Guard started and the sign-in
//! in it. Every command is answered with [`WAITING`] and every message of the browser is kept from
//! the driver. A command sent before the turn is answered the same way even when its answer comes
//! after it, because a script may have waited for what the person typed. When the turn ends the
//! driver gets the events it needs to know its pages again, without what may hold a code
//! ([`crate::turn_replay`]), and the fields the person typed in are empty ([`crate::turn_fields`]).

use std::collections::HashMap;
use std::sync::{
    Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak,
};
use std::time::{Duration, Instant, SystemTime};

use serde_json::{json, Value};

use crate::pump::Link;
use crate::turn_fields::{EMPTY_WITHIN, NOTE_WITHIN};
use crate::turn_replay::{hide_passed_pages, kept_part};

/// All the agent hears during a turn.
pub const WAITING: &str = "waiting for the person";
/// Pages of one connection, each with the number of the document it shows.
type LinkPages = (Arc<Link>, Vec<(Option<String>, u64)>);
/// Kept events past this end the connection.
const KEPT_EVENTS: usize = 8192;
const KEPT_BYTES: usize = 8 << 20;
/// How often the end of a turn looks at once for pages that opened or changed meanwhile. After that
/// it looks less often, and once its time is up it cuts their connection.
const ROUNDS: usize = 8;
/// A page that is still loading gets this long between two looks after that.
const SETTLE: Duration = Duration::from_millis(50);

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Now {
    held: bool,
    /// Counts the turns, so a connection sees a turn that began and ended while it was quiet.
    count: u64,
}

impl Now {
    pub(crate) fn is_held(self) -> bool {
        self.held
    }

    /// What a test's next turn, or the end of one, looks like.
    #[cfg(test)]
    pub(crate) fn next(self, held: bool) -> Self {
        Self {
            held,
            count: self.count + u64::from(held),
        }
    }
}

/// Whose turn it is, for every browser connection of one process.
#[derive(Default)]
pub struct Turn {
    pub(crate) now: RwLock<Now>,
    links: Mutex<Vec<Weak<Link>>>,
}

impl Turn {
    /// Gives the browser to the person. When this returns, no message is on its way to a driver
    /// and no command of a driver is on its way to the browser. False when it already was theirs.
    pub fn begin(&self) -> bool {
        let mut now = self.write();
        if now.held {
            return false;
        }
        now.held = true;
        now.count += 1;
        drop(now);
        // Nobody calls the person before the notes are taken. A busy page has no note after this
        // time, because it refuses a late one.
        let begun = SystemTime::now();
        let (noting, noted) = std::sync::mpsc::channel::<()>();
        for link in self.links() {
            let noting = noting.clone();
            std::thread::spawn(move || {
                link.note_fields(begun);
                drop(noting);
            });
        }
        drop(noting);
        let _ = noted.recv_timeout(NOTE_WITHIN);
        true
    }

    /// Gives the browser back to the agent. False when it was not the person's turn.
    pub fn end(&self) -> bool {
        self.end_by(Instant::now() + EMPTY_WITHIN)
    }

    /// The same with the moment after which a page is left instead of emptied.
    pub(crate) fn end_by(&self, until: Instant) -> bool {
        let mut emptied: Vec<LinkPages> = Vec::new();
        for round in 1.. {
            let mut now = self.write();
            if !now.held {
                return false;
            }
            // A page can open, or show another document, while the others are emptied. The driver
            // hears nothing until a look under this lock finds no such page.
            let left = self.not_in(&emptied);
            if left.is_empty() {
                now.held = false;
                break;
            }
            if round > ROUNDS && Instant::now() >= until {
                for (link, _) in &left {
                    link.cut();
                }
                now.held = false;
                break;
            }
            drop(now);
            if round > ROUNDS {
                std::thread::sleep(SETTLE);
            }
            std::thread::scope(|scope| {
                for (link, pages) in &left {
                    let pages: Vec<_> = pages.iter().map(|(page, _)| page.clone()).collect();
                    scope.spawn(move || link.empty_fields(&pages, until));
                }
            });
            emptied.extend(left);
        }
        for link in self.links() {
            link.wake();
        }
        true
    }

    /// The open pages of each connection that are not in `emptied` as they are now.
    fn not_in(&self, emptied: &[LinkPages]) -> Vec<LinkPages> {
        let mut left = Vec::new();
        for link in self.links() {
            let mut pages = link.page_documents();
            pages.retain(|page| {
                !emptied
                    .iter()
                    .any(|(known, pages)| Arc::ptr_eq(known, &link) && pages.contains(page))
            });
            if !pages.is_empty() {
                left.push((link, pages));
            }
        }
        left
    }

    pub fn is_on(&self) -> bool {
        self.read().held
    }

    /// Asks every open page, and every frame with its own connection, the same question. A page
    /// that does not answer is `None`. Empty when no page is open.
    pub fn ask_pages(&self, expression: &str) -> Vec<Option<String>> {
        self.links()
            .iter()
            .flat_map(|link| link.ask_pages(expression))
            .collect()
    }

    /// Puts the page on `site` in front of the person.
    pub fn show(&self, site: Option<&str>) {
        for link in self.links() {
            link.show(site);
        }
    }

    /// The cookies of the browser, as Chrome describes them. A cookie that several pages see is in
    /// it once. The second part says whether every open page answered.
    pub fn cookies(&self) -> (Vec<Value>, bool) {
        let answers: Vec<_> = self
            .links()
            .iter()
            .flat_map(|link| link.cookies())
            .collect();
        let is_whole = !answers.is_empty() && answers.iter().all(Option::is_some);
        let mut cookies: Vec<Value> = Vec::new();
        for cookie in answers.into_iter().flatten().flatten() {
            let same = |kept: &Value| {
                ["name", "domain", "path", "partitionKey"]
                    .iter()
                    .all(|part| kept[part] == cookie[part])
            };
            if !cookies.iter().any(same) {
                cookies.push(cookie);
            }
        }
        (cookies, is_whole)
    }

    /// Whether a driver is connected to a browser that this turn covers.
    pub fn covers_a_browser(&self) -> bool {
        !self.links().is_empty()
    }

    pub(crate) fn join(&self, link: &Arc<Link>) {
        let mut links = self.links.lock().unwrap_or_else(PoisonError::into_inner);
        links.retain(|link| link.strong_count() > 0);
        links.push(Arc::downgrade(link));
    }

    pub(crate) fn links(&self) -> Vec<Arc<Link>> {
        let links = self.links.lock().unwrap_or_else(PoisonError::into_inner);
        links.iter().filter_map(Weak::upgrade).collect()
    }

    /// Held while a message passes, so a turn never begins in the middle of one.
    pub(crate) fn read(&self) -> RwLockReadGuard<'_, Now> {
        self.now.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Now> {
        self.now.write().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What to do with one message of the browser.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Heard {
    /// The driver gets it as it is.
    Pass,
    /// The driver gets this instead.
    Instead(String),
    /// The driver gets nothing now.
    Nothing,
    /// Too much was kept: the connection has to end.
    TooMuch,
}

/// One connection's part in the turns.
#[derive(Default)]
pub(crate) struct Side(Mutex<Seen>);

#[derive(Default)]
struct Seen {
    count: u64,
    /// Commands that were on their way when a turn began, and how many of each id.
    stale: HashMap<u64, u32>,
    kept: Vec<Value>,
    kept_bytes: usize,
}

impl Seen {
    /// Whether this answer is to a command a turn overtook. It is then spent.
    fn overtook(&mut self, id: u64) -> bool {
        let Some(count) = self.stale.get_mut(&id) else {
            return false;
        };
        *count -= 1;
        if *count == 0 {
            self.stale.remove(&id);
        }
        true
    }
}

impl Side {
    /// Takes note of a turn that began. `pending` are the commands without an answer. Runs before
    /// either thread passes anything on.
    pub(crate) fn catch_up(&self, now: Now, pending: &HashMap<u64, u32>) {
        let mut seen = self.lock();
        if seen.count != now.count {
            seen.count = now.count;
            for (id, count) in pending {
                let stale = seen.stale.entry(*id).or_default();
                *stale = (*stale).max(*count);
            }
        }
    }

    /// What the driver may be sent first, now that no turn is on.
    pub(crate) fn kept(&self, now: Now) -> Vec<String> {
        if now.held {
            return Vec::new();
        }
        let mut seen = self.lock();
        seen.kept_bytes = 0;
        let mut kept = std::mem::take(&mut seen.kept);
        drop(seen);
        hide_passed_pages(&mut kept);
        kept.iter().map(Value::to_string).collect()
    }

    /// Judges one message of the browser. `answers` is the command it answers.
    pub(crate) fn hear(&self, now: Now, text: &str, answers: Option<u64>) -> Heard {
        let mut seen = self.lock();
        if let Some(id) = answers {
            if !seen.overtook(id) && !now.held {
                return Heard::Pass;
            }
            return Heard::Instead(waiting_answer(id, text));
        }
        if !now.held {
            return Heard::Pass;
        }
        let Some(event) = kept_part(text) else {
            return Heard::Nothing;
        };
        seen.kept_bytes += text.len();
        if seen.kept.len() >= KEPT_EVENTS || seen.kept_bytes > KEPT_BYTES {
            return Heard::TooMuch;
        }
        seen.kept.push(event);
        Heard::Nothing
    }

    fn lock(&self) -> MutexGuard<'_, Seen> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The answer to a command the turn overtook, for the session that sent it.
fn waiting_answer(id: u64, text: &str) -> String {
    let mut answer = json!({
        "id": id,
        "error": {"code": -32000, "message": format!("Held by HOL Guard: {WAITING}")},
    });
    let session = serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|reply| reply["sessionId"].as_str().map(str::to_owned));
    if let Some(session) = session {
        answer["sessionId"] = Value::from(session);
    }
    answer.to_string()
}

/// What Guard has to send itself so that the person's pages do not wait for a driver that hears
/// nothing: a new window starts, and a request the driver would have looked at goes on.
pub(crate) fn unblock(text: &str) -> Option<(&'static str, Value, Option<String>)> {
    if !text.contains("\"Target.attachedToTarget\"") && !text.contains("\"Fetch.") {
        return None;
    }
    let event = serde_json::from_str::<Value>(text).ok()?;
    let params = &event["params"];
    let session = event["sessionId"].as_str().map(str::to_owned);
    let request = json!({"requestId": params["requestId"]});
    match event["method"].as_str()? {
        "Target.attachedToTarget" if params["waitingForDebugger"] == true => Some((
            "Runtime.runIfWaitingForDebugger",
            json!({}),
            Some(params["sessionId"].as_str()?.to_owned()),
        )),
        "Fetch.requestPaused" => Some(("Fetch.continueRequest", request, session)),
        "Fetch.authRequired" => {
            let mut request = request;
            request["authChallengeResponse"] = json!({"response": "Default"});
            Some(("Fetch.continueWithAuth", request, session))
        }
        _ => None,
    }
}

/// Whether a target of this kind holds no page, so that nobody signs in there and it cannot tell
/// what is on screen. Every other kind counts as a page, a new kind too.
pub(crate) fn is_pageless(kind: &str) -> bool {
    [
        "tab",
        "browser",
        "worker",
        "shared_worker",
        "service_worker",
    ]
    .contains(&kind)
}
