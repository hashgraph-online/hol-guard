//! The person's turn (SBP-T062): while it lasts, a driver learns nothing from the browser.
//!
//! The connection stays open, since closing it would close a browser Guard started and the sign-in
//! in it. Every command is answered with [`WAITING`] and every message of the browser is kept from
//! the driver. A command sent before the turn is answered the same way even when its answer comes
//! after it, because a script may have waited for what the person typed. When the turn ends the
//! driver gets the events it needs to know its pages again, without the addresses' queries, page
//! titles and everything else that may hold a code.

use std::collections::HashSet;
use std::sync::{
    Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak,
};

use serde_json::{json, Value};

use crate::pump::Link;

/// All the agent hears during a turn.
pub const WAITING: &str = "waiting for the person";
/// Empties the fields a sign-in fills, so that a page still open after the turn does not show the
/// agent what the person typed there.
const CLEAR: &str = r#"(() => {
  const roots = [document];
  while (roots.length) {
    const root = roots.pop();
    for (const node of root.querySelectorAll('*')) {
      if (node.shadowRoot) roots.push(node.shadowRoot);
      if (!(node instanceof HTMLInputElement) || !node.value) continue;
      const hint = `${node.autocomplete} ${node.name} ${node.id}`.toLowerCase();
      const short = node.maxLength > 0 && node.maxLength <= 10;
      if (node.type === 'password' || node.type === 'tel' || node.type === 'number' || short
          || node.inputMode === 'numeric' || /one-time|otp|code|pin|token|passw/.test(hint)) {
        node.value = '';
      }
    }
  }
  return 'done';
})()"#;
/// Kept events past this end the connection.
const KEPT_EVENTS: usize = 8192;

/// Events a driver needs afterwards to know its pages and frames. None holds page content once
/// [`strip`] ran.
const KEPT: [&str; 14] = [
    "Target.attachedToTarget",
    "Target.detachedFromTarget",
    "Target.targetCreated",
    "Target.targetDestroyed",
    "Target.targetInfoChanged",
    "Page.frameAttached",
    "Page.frameDetached",
    "Page.frameNavigated",
    "Page.lifecycleEvent",
    "Page.frameStartedLoading",
    "Page.frameStoppedLoading",
    "Runtime.executionContextCreated",
    "Runtime.executionContextDestroyed",
    "Runtime.executionContextsCleared",
];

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
}

/// Whose turn it is, for every browser connection of one process.
#[derive(Default)]
pub struct Turn {
    now: RwLock<Now>,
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
        true
    }

    /// Gives the browser back to the agent. False when it was not the person's turn.
    pub fn end(&self) -> bool {
        if self.is_on() {
            // While the driver still hears nothing.
            self.ask_pages(CLEAR);
        }
        let ended = std::mem::take(&mut self.write().held);
        if ended {
            for link in self.links() {
                link.wake();
            }
        }
        ended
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
    /// it once.
    pub fn cookies(&self) -> Vec<Value> {
        let mut cookies: Vec<Value> = Vec::new();
        for cookie in self.links().iter().flat_map(|link| link.cookies()) {
            let same = |kept: &Value| {
                ["name", "domain", "path", "partitionKey"]
                    .iter()
                    .all(|part| kept[part] == cookie[part])
            };
            if !cookies.iter().any(same) {
                cookies.push(cookie);
            }
        }
        cookies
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

    fn links(&self) -> Vec<Arc<Link>> {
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
    /// Commands that were on their way when a turn began.
    stale: HashSet<u64>,
    kept: Vec<Value>,
}

impl Side {
    /// Takes note of a turn that began. `pending` are the commands without an answer. Runs before
    /// either thread passes anything on.
    pub(crate) fn catch_up(&self, now: Now, pending: impl IntoIterator<Item = u64>) {
        let mut seen = self.lock();
        if seen.count != now.count {
            seen.count = now.count;
            seen.stale.extend(pending);
        }
    }

    /// What the driver may be sent first, now that no turn is on.
    pub(crate) fn kept(&self, now: Now) -> Vec<String> {
        if now.held {
            return Vec::new();
        }
        let kept = std::mem::take(&mut self.lock().kept);
        kept.iter().map(Value::to_string).collect()
    }

    /// Judges one message of the browser. `answers` is the command it answers.
    pub(crate) fn hear(&self, now: Now, text: &str, answers: Option<u64>) -> Heard {
        let mut seen = self.lock();
        if let Some(id) = answers {
            if !seen.stale.remove(&id) && !now.held {
                return Heard::Pass;
            }
            return Heard::Instead(waiting_answer(id, text));
        }
        if !now.held {
            return Heard::Pass;
        }
        let Ok(mut event) = serde_json::from_str::<Value>(text) else {
            return Heard::Nothing;
        };
        if !event["method"]
            .as_str()
            .is_some_and(|method| KEPT.contains(&method))
        {
            return Heard::Nothing;
        }
        if seen.kept.len() >= KEPT_EVENTS {
            return Heard::TooMuch;
        }
        strip(&mut event);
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

/// Leaves of an event only what places a page or a frame. An address keeps its site and path: a
/// sign-in puts its codes in the query and the fragment.
fn strip(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            for (name, value) in fields {
                match (name.as_str(), &mut *value) {
                    ("url" | "documentURL" | "unreachableUrl", Value::String(address)) => {
                        let end = address.find(['?', '#']).unwrap_or(address.len());
                        address.truncate(end);
                        if !address.starts_with("http") && !address.starts_with("about:") {
                            address.clear();
                        }
                    }
                    ("title" | "urlFragment", value) => *value = Value::from(""),
                    // A page may write anything in a frame's name. A context's name is the
                    // driver's own, and it finds its context by it.
                    ("frame", Value::Object(frame)) => {
                        if frame.contains_key("name") {
                            frame.insert("name".to_owned(), Value::from(""));
                        }
                        strip(value);
                    }
                    _ => strip(value),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(strip),
        _ => {}
    }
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
