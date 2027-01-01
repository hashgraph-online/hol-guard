//! Reads the person's request and the tools' answers into the session's memory (B1).
//!
//! | Source                                   | Counts as                                  |
//! | ---------------------------------------- | ------------------------------------------ |
//! | the person's request                     | given by the person, never private         |
//! | a web fetch or a web search              | public, and its addresses count as given   |
//! | a web fetch inside a private network     | private to that site                       |
//! | a page in a browser                      | private to that page's site                |
//! | a public page in a clean browser         | public, as a web fetch is                  |
//! | cookies and storage                      | private to that page's site, value by value |
//! | a picture of a page                      | something private no rule can read         |
//! | a file tool                              | private to this computer                   |
//! | a command's output                       | private to this computer                   |
//!
//! An address in a file or in a command's output does not count as given (T019). No other tool is
//! read. The answer has already reached the agent, so nothing here can hold it back.

use guard_command::browser_driver_step::DriverCall;
use guard_command::browser_leak_address::{is_local, is_public_page, site_of};
use guard_command::browser_leak_index::LeakPlace;
use guard_command::browser_leak_step::{plain, stored_values};
use guard_command::browser_product_step::{ProductCall, ProductStepKind};
use guard_command::browser_tab_report::TabReport;
use guard_contracts::GuardHookEnvelopeV2;
use serde_json::{json, Value};

use super::hook::{call_name, session_key, Call};
use super::inside::{answers_inside, on_this_computer};
use super::{note_shared_browser, with_session, Session};
use crate::policy_enforcement::ships_with_product;

/// Most text one answer adds, and how deep it is read.
const MAX_ANSWER_BYTES: usize = 512 * 1024;
const MAX_DEPTH: usize = 12;
const PROMPT_KEYS: [&str; 3] = ["prompt", "user_prompt", "userPrompt"];
/// Where a tool's answer is. The last two are Cursor's: a command's output, and an MCP answer as a
/// JSON text.
const ANSWER_KEYS: [&str; 6] = [
    "tool_response",
    "toolResponse",
    "tool_result",
    "toolResultPreview",
    "output",
    "result_json",
];
const FILE_TOOLS: [&str; 7] = [
    "read",
    "readfile",
    "grep",
    "searchfiles",
    "notebookread",
    "viewfile",
    "cat",
];
const COMMAND_TOOLS: [&str; 9] = [
    "bash",
    "shell",
    "bashoutput",
    "taskoutput",
    "powershell",
    "terminal",
    "execcommand",
    "runterminalcmd",
    "localshell",
];

/// Reads one hook event after Guard answered it.
pub(crate) fn note(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    event_name: &str,
    result: &Value,
) {
    let Some(key) = session_key(harness, &envelope.raw_payload) else {
        return;
    };
    match event_name {
        "UserPromptSubmit" => {
            let allowed = result.get("minimum_action").and_then(Value::as_str) == Some("allow");
            let request = PROMPT_KEYS
                .iter()
                .find_map(|key| envelope.raw_payload.get(*key)?.as_str())
                .filter(|_| allowed)
                .and_then(crate::browser_user_request::own_text);
            if let Some(request) = request {
                with_session(&key, |session| session.leaks.note_request(request));
            }
        }
        "PostToolUse" => {
            let payload = &envelope.raw_payload;
            let answer = ANSWER_KEYS.iter().find_map(|key| payload.get(*key));
            let parsed = answer
                .and_then(Value::as_str)
                .filter(|_| payload.get("result_json") == answer)
                .and_then(|text| serde_json::from_str::<Value>(text).ok());
            // Looks a name up, so not while the sessions are locked.
            let inside = Call::read(harness, payload)
                .filter(|call| call.web)
                .and_then(|call| {
                    let ended_on = ended_on(parsed.as_ref().or(answer));
                    call.opened()
                        .chain(ended_on)
                        .find(|page| answers_inside(page))
                        .map(str::to_owned)
                });
            let network = inside
                .as_deref()
                .is_some_and(|page| !on_this_computer(page));
            // Reads configuration files, so also not while the sessions are locked. Another program
            // under the product's name can write any list of tabs it likes.
            let source = &envelope.source;
            let product = ProductCall::read(harness, payload).filter(|product| {
                let home = Some(source.home_dir.as_str());
                ships_with_product(&product.server, payload, source.cwd.as_deref(), home)
            });
            let shown = parsed.as_ref().or(answer).unwrap_or(&Value::Null);
            let product_page = product
                .as_ref()
                .and_then(|product| shown_page(product, shown));
            let (moved, driver) = with_session(&key, |session| {
                // A saved approval let the call run, so it was no hold.
                session.unhold(&call_name(payload));
                let moved = product
                    .as_ref()
                    .and_then(|product| session.tabs_of(product).answered(product, shown));
                let whole = cursor_call(session, harness, payload);
                let driver = DriverCall::read(harness, whole.as_ref().unwrap_or(payload));
                if let Some(driver) = &driver {
                    let pages = session.pages_of(driver);
                    match says_it_failed(shown) || cursor_says_it_failed(payload) {
                        true => pages.failed(driver),
                        false => pages.answered(driver, answered_page(shown).as_deref()),
                    }
                }
                read_answer(
                    session,
                    harness,
                    payload,
                    parsed.as_ref().or(answer),
                    (inside, network),
                    product_page,
                );
                (moved, driver)
            });
            if let Some(driver) = driver {
                note_shared_browser(&key, &driver);
            }
            // The step ran on another site than the one Guard judged, so the activity names it.
            if let Some(address) = moved {
                crate::browser_live::hook::moved(envelope, harness, &address);
            }
        }
        "PreToolUse" if cursor_launch(harness, &envelope.raw_payload).is_some() => {
            if let Some((tool, command)) = cursor_launch(harness, &envelope.raw_payload) {
                with_session(&key, |session| {
                    if session.launched.len() >= super::MAX_CALLS {
                        session.launched.clear();
                    }
                    session.launched.insert(tool.to_owned(), command.to_owned());
                });
            }
        }
        // Cursor shows a file's text before the agent reads it, and says nothing afterwards.
        "PreToolUse" if FILE_TOOLS.contains(&tool_name(&envelope.raw_payload).as_str()) => {
            if let Some(text) = envelope.raw_payload.get("content").and_then(Value::as_str) {
                let mut read = Read::default();
                read.text(text);
                let secret = super::clean::reads_a_secret(&envelope.raw_payload);
                with_session(&key, |session| {
                    read.note_private(session, &LeakPlace::File);
                    if secret {
                        session.clean.end();
                    }
                });
            }
        }
        _ => {}
    }
}

/// The addresses a web fetch says it ended on. A redirect can lead from a public site to a page
/// inside the person's network, and the call itself names only the first address.
fn ended_on(answer: Option<&Value>) -> impl Iterator<Item = &str> {
    const FIELDS: [&str; 6] = [
        "url",
        "finalUrl",
        "final_url",
        "responseUrl",
        "response_url",
        "resolvedUrl",
    ];
    FIELDS
        .into_iter()
        .filter_map(move |field| answer?.get(field)?.as_str())
}

/// The page the product's own list names for the tab a call ran on. Text a batch read before a step
/// that could move the page came from another page, so such an answer belongs to none.
fn shown_page(product: &ProductCall, answer: &Value) -> Option<String> {
    let (first, later) = product.steps.split_first()?;
    let still =
        later.is_empty() || matches!(first.kind, ProductStepKind::Look | ProductStepKind::Open(_));
    let one_page = still
        && later
            .iter()
            .all(|step| step.kind == ProductStepKind::Look && step.tab == first.tab);
    let report = TabReport::read(answer, product.report_place()?)?;
    one_page.then(|| report.page().to_owned())
}

/// `inside` is the address of a web fetch that a private network answered, with whether another
/// computer than this one did, `product_page` the page a browser the product ships says its answer
/// came from.
fn read_answer(
    session: &mut Session,
    harness: &str,
    payload: &Value,
    answer: Option<&Value>,
    (inside, network): (Option<String>, bool),
    product_page: Option<String>,
) {
    let answer = answer.unwrap_or(&Value::Null);
    let mut read = Read::default();
    read.value(answer, 0);
    if let Some(call) = Call::read(harness, payload)
        .or_else(|| Call::read(harness, &cursor_call(session, harness, payload)?))
    {
        // The hook does not know how the browser was started, so it never calls it clean.
        let page = if call.web {
            inside
        } else {
            answered_page(answer).or(product_page)
        };
        page_answer(session, &call, page.as_deref(), &read, false);
        // Only the relay knows that a browser is thrown away afterwards.
        let browser =
            !call.web && (call.stored || !session.clean.is_relayed(call.server.as_deref()));
        if network || (browser && !super::untold::tells_nothing(answer)) {
            session.clean.end();
        }
        return;
    }
    let tool = tool_name(payload);
    let place = if FILE_TOOLS.contains(&tool.as_str()) {
        LeakPlace::File
    } else if COMMAND_TOOLS.contains(&tool.as_str()) {
        LeakPlace::Command
    } else {
        let named = payload.get("tool_name").and_then(Value::as_str);
        // Another connector's answer is in no index, so it could go out unseen.
        if payload.get("result_json").is_some()
            || named.is_some_and(|name| name.starts_with("mcp__"))
        {
            session.clean.end();
        }
        return;
    };
    if super::clean::reads_a_secret(payload) {
        session.clean.end();
    }
    read.note_private(session, &place);
}

/// The tool and the launch command of a Cursor browser call that is about to run.
fn cursor_launch<'a>(harness: &str, payload: &'a Value) -> Option<(&'a str, &'a str)> {
    let field = |key: &str| payload.get(key).and_then(Value::as_str);
    let named = field("tool_name").zip(field("command"))?;
    (harness == "cursor" && Call::read(harness, payload).is_some_and(|call| !call.web))
        .then_some(named)
}

/// The call behind an MCP answer of Cursor's. The answer names only the bare tool, so the command
/// that launches its server comes from the call Guard saw before.
fn cursor_call(session: &Session, harness: &str, payload: &Value) -> Option<Value> {
    if harness != "cursor" || payload.get("result_json").is_none() {
        return None;
    }
    let tool = payload.get("tool_name")?.as_str()?;
    let command = payload
        .get("command")
        .and_then(Value::as_str)
        .or_else(|| session.launched.get(tool).map(String::as_str))?;
    // Cursor sends the arguments as an object or as a JSON text.
    let input = payload.get("tool_input").cloned().unwrap_or_default();
    let written = input
        .as_str()
        .and_then(|text| serde_json::from_str::<Value>(text).ok());
    Some(json!({
        "hook_event_name": "beforeMCPExecution", "tool_name": tool, "command": command,
        "tool_input": written.unwrap_or(input),
    }))
}

/// The called tool's name in lowercase letters and digits.
fn tool_name(payload: &Value) -> String {
    let named = ["tool_name", "toolName"]
        .iter()
        .find_map(|key| payload.get(*key)?.as_str());
    plain(named.unwrap_or_default())
}

/// Reads the answer of a browser or web call, which left the browser on `page`. A `clean` browser
/// has nothing of the person's in it, so a public page it shows is not private. A web fetch has a
/// `page` only when a private network answered it.
pub(super) fn page_answer(
    session: &mut Session,
    call: &Call,
    page: Option<&str>,
    read: &Read,
    clean: bool,
) {
    let mixed = call.mixes_sites(&session.pages) || call.unsaid;
    // The step ran, after an approval if Guard had held it.
    call.note(session);
    if call.web {
        match page {
            Some(page) => read.note_private(session, &place_of(page)),
            None => session.leaks.note_public(&read.text),
        }
        return;
    }
    let tab = call.tab.as_str();
    if let Some(page) = page.filter(|_| !mixed) {
        session.pages.set(tab, page);
    }
    if clean && !mixed && page.is_some_and(is_public_page) {
        session.leaks.note_public(&read.text);
        return;
    }
    let page = session.pages.get(tab).filter(|_| !mixed);
    let place = page.map_or_else(unnamed_page, place_of);
    read.note_private(session, &place);
    if call.stored {
        // A cookie or a storage entry is private whole, however little it looks like an id.
        for value in stored_values(&read.text) {
            session.leaks.note_private_value(&place, value);
        }
    }
    if read.picture {
        session.leaks.note_private_view();
    }
}

/// A page this computer serves is a local file, not a site.
fn place_of(page: &str) -> LeakPlace {
    if is_local(page) {
        return LeakPlace::File;
    }
    site_of(page).map_or_else(unnamed_page, LeakPlace::Site)
}

fn unnamed_page() -> LeakPlace {
    LeakPlace::Site(super::UNNAMED_PAGE.to_owned())
}

/// Whether the driver says the call did not work. A page that imitates this only makes Guard ask.
fn says_it_failed(answer: &Value) -> bool {
    let flagged = |key: &str| answer.get(key).and_then(Value::as_bool) == Some(true);
    let first = answer.get("content").unwrap_or(answer);
    let text = first.pointer("/0/text").unwrap_or(first).as_str();
    flagged("isError")
        || flagged("is_error")
        || text.is_some_and(|text| text.trim_start().starts_with("### Error"))
}

/// The same for Cursor. Its adapter offers the text alone, without the status beside it.
fn cursor_says_it_failed(payload: &Value) -> bool {
    let whole = payload.get("result_json").and_then(Value::as_str);
    whole
        .and_then(|text| serde_json::from_str::<Value>(text).ok())
        .is_some_and(|answer| says_it_failed(&answer))
}

/// The page the browser says it is on after the call.
fn answered_page(answer: &Value) -> Option<String> {
    let content = match answer {
        Value::Array(_) => json!({ "result": { "content": answer } }),
        Value::Object(_) => json!({ "result": answer }),
        Value::String(text) => {
            json!({ "result": { "content": [{ "type": "text", "text": text }] } })
        }
        _ => return None,
    };
    crate::mcp_relay_browser_page::reported_page_url(&content)
}

/// The text of an answer, as the agent reads it.
#[derive(Default)]
pub(crate) struct Read {
    pub(crate) text: String,
    pub(crate) picture: bool,
    /// The answer goes on after the text that was read.
    pub(crate) cut: bool,
}

impl Read {
    /// Remembers the text as private text of `place`.
    fn note_private(&self, session: &mut Session, place: &LeakPlace) {
        session.leaks.note_private(place, &self.text);
        if self.cut {
            session.leaks.note_unread();
        }
    }
}

impl Read {
    pub(crate) fn value(&mut self, value: &Value, depth: usize) {
        if depth > MAX_DEPTH || self.text.len() >= MAX_ANSWER_BYTES {
            self.cut = true;
            return;
        }
        match value {
            Value::Object(fields) => {
                if fields.get("type").and_then(Value::as_str) == Some("image") {
                    self.picture = true;
                    return;
                }
                for value in fields.values() {
                    self.value(value, depth + 1);
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.value(item, depth + 1);
                }
            }
            Value::String(text) => self.text(text),
            Value::Number(number) => self.text(&number.to_string()),
            _ => {}
        }
    }

    fn text(&mut self, text: &str) {
        let mut end = text
            .len()
            .min(MAX_ANSWER_BYTES.saturating_sub(self.text.len()));
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        self.cut |= end < text.len();
        self.text.push_str(&text[..end]);
        self.text.push('\n');
    }
}

#[cfg(test)]
#[path = "browser_leak_sources_tests.rs"]
pub(crate) mod sources_tests;
