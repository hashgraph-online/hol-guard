//! The undo journal routes the Desktop view reads and restores through
//! (ADR 0027, GSB-T134).
//!
//! | Route              | Method | Answer                                          |
//! | ------------------ | ------ | ----------------------------------------------- |
//! | `/v1/undo`         | GET    | the newest sessions and calls the journal holds |
//! |                    |        | as counts (the `hol-guard undo list` answer,    |
//! |                    |        | bounded so it fits the dashboard's reader)      |
//! | `/v1/undo/restore` | POST   | restores one `call` or one `session` (the       |
//! |                    |        | `hol-guard undo restore` answer)                |
//!
//! Both call the same code as the CLI. A restore names a call or a session,
//! never a path: the view lists counts only, so it has no path to name.
//! Nothing here returns a path, a file's contents or a command.

use serde_json::{json, Value};

use crate::undo_journal_cli::{journal, Target};

const LIST: &str = "/v1/undo";
const RESTORE: &str = "/v1/undo/restore";
const SCHEMA: &str = "guard-undo-cli.v1";
const MAX_BODY_BYTES: usize = 1024;
const MAX_ID_CHARS: usize = 128;
/// The listing's bound: about a megabyte at most, half what the dashboard's
/// JSON reader accepts. Each session keeps its totals over every call.
const LIST_SESSIONS: usize = 200;
const LIST_CALLS: usize = 50;

/// Whether this module answers `method path`.
pub(crate) fn owns(method: &str, path: &str) -> bool {
    matches!((method, path), ("GET", LIST) | ("POST", RESTORE))
}

/// The status and answer for `method path` with `body`.
pub(crate) fn serve(
    guard_home: &std::path::Path,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, Value) {
    let result = match (method, path) {
        ("GET", LIST) => journal::list(guard_home, Some((LIST_SESSIONS, LIST_CALLS))),
        ("POST", RESTORE) => match target(body) {
            Some(target) => journal::restore(guard_home, &target, None),
            None => return failure("invalid_request"),
        },
        _ => return failure("not_found"),
    };
    match result {
        Ok(answer) => (200, answer),
        Err(code) => failure(code),
    }
}

fn failure(code: &str) -> (u16, Value) {
    let status = match code {
        "invalid_request" => 400,
        "not_found" | "undo_not_found" => 404,
        _ => 503,
    };
    (
        status,
        json!({"schema": SCHEMA, "status": "error", "code": code}),
    )
}

/// The one call or session a restore body names: `{"call": id}` or
/// `{"session": digest}`, and nothing else.
fn target(body: &[u8]) -> Option<Target> {
    if body.len() > MAX_BODY_BYTES {
        return None;
    }
    let Value::Object(fields) = serde_json::from_slice::<Value>(body).ok()? else {
        return None;
    };
    if fields.len() != 1 {
        return None;
    }
    let (name, value) = fields.into_iter().next()?;
    let id = value.as_str().filter(|id| valid_id(id))?.to_owned();
    match name.as_str() {
        "call" => Some(Target::Call(id)),
        "session" => Some(Target::Session(id)),
        _ => None,
    }
}

/// Journal ids are generated names: letters, digits, `-` and `_`.
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_CHARS
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

#[cfg(test)]
#[path = "undo_journal_routes_tests.rs"]
mod tests;
