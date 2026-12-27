//! BPN-T081: the "You asked" line on a browser card (PRD B7).
//!
//! An agent tool that passes the person's request to Guard's prompt hook lets the card show it, so
//! a step that has nothing to do with the request stands out. The line is the first line of the
//! request, masked and shortened. A tool that passes no request, and a session whose request Guard
//! did not see, has no line; Guard never guesses one.
//!
//! The line stays on the device. It is held in memory until a browser call of the same session
//! asks. Only then is it written, to its own table in the local store. The approval row carries
//! only a random reference to it, so a row that Guard Cloud syncs never contains the request.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::Duration;

use rusqlite::{params, Connection, OpenFlags};
use serde_json::{json, Map, Value};

use crate::hook_evidence_store_gate::hold_storage_gate;
use crate::local_store_read::STORE_FILE_NAME;

/// The filed fact: which stored line belongs to the row.
const REF_FIELD: &str = "user_request_ref";
/// The card field the line is shown in.
pub(crate) const CARD_FIELD: &str = "user_request";
/// The harnesses whose prompt hook carries the person's request (ADR 0026, section 5).
const HARNESSES: [&str; 11] = [
    "claude-code",
    "cline",
    "codex",
    "cursor",
    "grok",
    "kimi",
    "omp",
    "pi",
    "qoder",
    "zcode",
    "z-code",
];
const PROMPT_EVENT: &str = "UserPromptSubmit";
/// The keys a harness spells its prompt with, as the prompt review reads it.
const PROMPT_KEYS: [&str; 3] = ["prompt", "user_prompt", "userPrompt"];
const MAX_CHARS: usize = 140;
/// Only this much of a prompt is read for its first line.
const MAX_READ_BYTES: usize = 16 * 1024;
const MAX_SESSIONS: usize = 256;
/// How long a stored line is kept. A card older than this shows no line.
const KEEP_SECONDS: i64 = 7 * 24 * 60 * 60;
const BUSY_TIMEOUT: Duration = Duration::from_millis(250);
const MASK: &str = "[hidden]";
/// Words that say a secret follows, as a person writes them.
const SECRET_WORDS: [&str; 14] = [
    "cvc",
    "cvv",
    "code",
    "key",
    "login",
    "otp",
    "passcode",
    "passphrase",
    "passwd",
    "password",
    "pin",
    "pwd",
    "secret",
    "token",
];
/// Words that stand between a secret word and the secret.
const LINKING_WORDS: [&str; 6] = ["is", "as", "with", "to", "was", "use"];
const CREATE: &str = "create table if not exists guard_browser_user_requests (
    request_ref text primary key,
    line text not null,
    expires_unix integer not null
)";

struct Asked {
    session: String,
    line: String,
}

static ASKED: LazyLock<Mutex<VecDeque<Asked>>> = LazyLock::new(|| Mutex::new(VecDeque::new()));

fn session(harness: &str, payload: &Map<String, Value>) -> Option<String> {
    crate::mcp_tool_policy_provider::hook::session_id_of(harness, payload)
}

/// Hold the request an allowed prompt event carries for its session. A newer prompt that is not
/// allowed or has no readable line clears the older one, so a card never names a stale request.
pub(crate) fn note(harness: &str, event: &str, result: &Value, payload: &Value) {
    if event != PROMPT_EVENT || !HARNESSES.contains(&harness) {
        return;
    }
    let Some((payload, session)) = payload
        .as_object()
        .and_then(|payload| Some((payload, session(harness, payload)?)))
    else {
        return;
    };
    let allowed = result.get("minimum_action").and_then(Value::as_str) == Some("allow");
    let line = PROMPT_KEYS
        .iter()
        .find_map(|key| payload.get(*key).and_then(Value::as_str))
        .filter(|_| allowed)
        .and_then(shown_line);
    let mut asked = ASKED.lock().unwrap_or_else(PoisonError::into_inner);
    asked.retain(|held| held.session != session);
    if let Some(line) = line {
        if asked.len() >= MAX_SESSIONS {
            asked.pop_front();
        }
        asked.push_back(Asked { session, line });
    }
}

/// File on `intent` a reference to the request its session was last given, and store the line. A
/// store that cannot take it files nothing.
pub(crate) fn file(
    guard_home: &Path,
    harness: &str,
    payload: &Map<String, Value>,
    intent: &mut Value,
) {
    let Some(fields) = intent.as_object_mut() else {
        return;
    };
    fields.remove(REF_FIELD);
    let Some(session) = session(harness, payload) else {
        return;
    };
    let line = ASKED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .find(|held| held.session == session)
        .map(|held| held.line.clone());
    if let Some(reference) = line.and_then(|line| store(guard_home, &line)) {
        fields.insert(REF_FIELD.to_owned(), json!(reference));
    }
}

fn store(guard_home: &Path, line: &str) -> Option<String> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).ok()?;
    let reference = hex::encode(nonce);
    let _gate = hold_storage_gate(guard_home, Duration::ZERO).ok()?;
    let connection = Connection::open_with_flags(
        guard_home.join(STORE_FILE_NAME),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    let now = now_unix();
    connection.busy_timeout(BUSY_TIMEOUT).ok()?;
    connection.execute_batch(CREATE).ok()?;
    connection
        .execute(
            "delete from guard_browser_user_requests where expires_unix <= ?1",
            params![now],
        )
        .ok()?;
    connection
        .execute(
            "insert into guard_browser_user_requests (request_ref, line, expires_unix) \
             values (?1, ?2, ?3)",
            params![reference, line, now + KEEP_SECONDS],
        )
        .ok()?;
    Some(reference)
}

/// The line stored for the row `intent` was filed on.
pub(crate) fn line_of(connection: &Connection, intent: &Value) -> Option<String> {
    let reference = intent.get(REF_FIELD)?.as_str()?;
    connection
        .query_row(
            "select line from guard_browser_user_requests \
             where request_ref = ?1 and expires_unix > ?2",
            params![reference, now_unix()],
            |row| row.get(0),
        )
        .ok()
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// The first line the person wrote, masked before it is shortened so that no cut hides a secret
/// from the masks.
fn shown_line(prompt: &str) -> Option<String> {
    let mut end = prompt.len().min(MAX_READ_BYTES);
    while !prompt.is_char_boundary(end) {
        end -= 1;
    }
    let line = own_text(&prompt[..end])?
        .lines()
        .find(|line| !line.trim().is_empty())?;
    // A tab is a word boundary the masks need, and the display filter would remove it.
    let line: String = line
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .collect();
    let line = guard_command::browser_card::display_name(&line)?;
    // The named secrets go first: the general masks can take the word before a value and leave it.
    let masked = mask_named_secrets(&line);
    let masked = guard_command::cloud_scrub::redact_sensitive_text(&masked);
    let masked = guard_command::redacted_command_tokens::redact_text(&masked)
        .text
        .replace("[redacted]", MASK)
        .replace(&format!("{MASK} {MASK}"), MASK);
    if masked.chars().count() <= MAX_CHARS {
        return Some(masked);
    }
    let cut: String = masked.chars().take(MAX_CHARS - 1).collect();
    Some(format!("{}…", cut.trim_end()))
}

/// `prompt` after the tagged blocks an agent tool puts before the person's own words. Text that
/// opens a block without closing it is the tool's, so nothing is left.
pub(crate) fn own_text(prompt: &str) -> Option<&str> {
    let mut rest = prompt.trim_start();
    while let Some(tagged) = rest.strip_prefix('<') {
        let name_end = tagged.find(|c: char| !(c.is_ascii_alphanumeric() || "-_".contains(c)))?;
        if !tagged.starts_with(|c: char| c.is_ascii_alphabetic()) {
            break;
        }
        let close = format!("</{}>", &tagged[..name_end]);
        let at = tagged.find(&close)?;
        rest = tagged[at + close.len()..].trim_start();
    }
    (!rest.is_empty()).then_some(rest)
}

/// `line` with what follows a word such as "password" or "code" hidden when it looks like a value:
/// it holds a digit or a symbol, or the person quoted it or linked it with "is", a colon or an
/// equals sign. A quoted value is hidden up to its closing quote, or to the end of the line.
fn mask_named_secrets(line: &str) -> String {
    let mut words: Vec<String> = Vec::new();
    // How many of the next words may still be the secret, and whether one was announced.
    let (mut left, mut linked) = (0, false);
    // The quote that ends the value being hidden.
    let mut until: Option<char> = None;
    for word in line.split_whitespace() {
        if let Some(close) = until {
            if closes(word, close) {
                until = None;
            }
            continue;
        }
        if let Some((name, value)) = assigned_secret(word) {
            (left, until) = (0, open_quote(value));
            words.push(format!("{name}{MASK}"));
            continue;
        }
        let bare = word.trim_matches(|c: char| !c.is_alphanumeric());
        let lower = bare.to_lowercase();
        // After one label, a quoted word is the value, also when it is itself a label.
        let quoted_value = left > 0 && quote_of(word).is_some();
        if !quoted_value && SECRET_WORDS.contains(&lower.as_str()) {
            (left, linked) = (3, word.ends_with([':', '=']));
            words.push(word.to_owned());
            continue;
        }
        if left > 0 {
            left -= 1;
            if LINKING_WORDS.contains(&lower.as_str()) || bare.is_empty() {
                linked |= lower == "is" || word.contains([':', '=']);
                words.push(word.to_owned());
                continue;
            }
            if linked || quote_of(word).is_some() || bare.chars().any(|c| !c.is_alphabetic()) {
                (left, until) = (0, open_quote(word));
                words.push(MASK.to_owned());
                continue;
            }
        }
        words.push(word.to_owned());
    }
    words.join(" ")
}

/// `word` split after the sign that gives a named secret its value, as in `pin=4821`.
fn assigned_secret(word: &str) -> Option<(&str, &str)> {
    word.match_indices([':', '=']).find_map(|(at, sign)| {
        let (name, value) = (&word[..at], &word[at + sign.len()..]);
        let last = name
            .trim_end_matches(|c: char| !c.is_alphanumeric())
            .rsplit(|c: char| !c.is_alphanumeric())
            .next()?;
        let named = SECRET_WORDS.contains(&last.to_lowercase().as_str());
        (named && value.chars().any(char::is_alphanumeric))
            .then(|| (&word[..at + sign.len()], value))
    })
}

/// The closing quote of a value that starts with a quote.
fn quote_of(value: &str) -> Option<char> {
    match value.chars().next()? {
        '\u{201c}' => Some('\u{201d}'),
        '\u{2018}' => Some('\u{2019}'),
        quote @ ('"' | '\'' | '`') => Some(quote),
        _ => None,
    }
}

/// The quote `value` opens and does not close.
fn open_quote(value: &str) -> Option<char> {
    let close = quote_of(value)?;
    let rest = value
        .char_indices()
        .nth(1)
        .map_or("", |(at, _)| &value[at..]);
    (!closes(rest, close)).then_some(close)
}

/// Whether `word` ends a quoted value: an apostrophe inside a word, as in "don't", does not.
fn closes(word: &str, close: char) -> bool {
    word.rsplit_once(close)
        .is_some_and(|(_, after)| !after.chars().any(char::is_alphanumeric))
}

#[cfg(test)]
#[path = "browser_user_request_tests.rs"]
mod tests;
