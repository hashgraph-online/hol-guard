//! Shared pieces of the native CLI commands that talk to the daemon's routes: a refusal, how a
//! daemon client answer becomes a row or a refusal, and how a value prints for a person.

use std::io::Write;

use serde_json::{json, Map, Value};

/// A refusal shown as `code: message`, or as the JSON error object.
#[derive(Debug, PartialEq)]
pub(crate) struct Failure {
    pub(crate) code: String,
    pub(crate) message: String,
}

pub(crate) fn failure(code: &str, message: &str) -> Failure {
    Failure {
        code: code.to_owned(),
        message: message.to_owned(),
    }
}

/// A daemon answer row, or why there is none.
pub(crate) type Reply = Result<Map<String, Value>, Failure>;

/// Write the refusal and return the exit code for it.
pub(crate) fn fail(refusal: &Failure, json: bool, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    if json {
        let error = json!({"code": refusal.code, "message": refusal.message});
        let body = json!({"ok": false, "error": error});
        let _ = writeln!(out, "{body}");
    } else {
        let _ = writeln!(err, "{}: {}", refusal.code, refusal.message);
    }
    2
}

/// A daemon client answer as a row, or the refusal it carries. An HTTP refusal keeps the daemon's
/// own code; a refusal with no reply means the daemon could not be reached.
pub(crate) fn daemon_answer(reply: &Value) -> Reply {
    if let Some(answer) = reply.get("ok").and_then(Value::as_object) {
        return Ok(answer.clone());
    }
    let message = reply
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("Guard daemon request failed");
    let code = match reply.get("code").and_then(Value::as_str) {
        Some(code) if !code.is_empty() => code,
        _ if reply.get("status").is_some_and(Value::is_u64) => "daemon_request_failed",
        _ => "daemon_unavailable",
    };
    Err(failure(code, message))
}

/// The value as a person reads it: text as is, a missing value as `None`.
pub(crate) fn show(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "None".to_owned(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Bool(true)) => "True".to_owned(),
        Some(Value::Bool(false)) => "False".to_owned(),
        Some(other) => other.to_string(),
    }
}

/// Whether the value says something: not missing, empty, zero or false.
pub(crate) fn present(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|number| number != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(fields)) => !fields.is_empty(),
    }
}
