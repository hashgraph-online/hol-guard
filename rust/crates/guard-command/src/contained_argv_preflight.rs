//! A command's inert prefix split and optional contained program preflight.

use super::contained_kind;
use crate::contained_prefix::command_prefix_split;
use crate::contained_run_prefix::run_prefix_peel;
use crate::restricted_command::{error_reply, RestrictedPytestError};
use serde_json::{json, Value};

/// Read the issued command once. A carried or dropped setting requires the
/// original receipt before the caller may ask about the remaining program.
pub(super) fn program(words: &[String]) -> Value {
    let (index, assignments, dropped) = command_prefix_split(words, true);
    if dropped || !assignments.is_empty() {
        return json!({"core": &words[index..], "recheck": assignments});
    }
    preflight(&words[index..], true)
}

fn preflight(command: &[String], select: bool) -> Value {
    let (core, seconds) = run_prefix_peel(command);
    // Keep the clock even on rejection. A live workspace receipt can
    // still run the original command under that same timeout.
    let classification = if select {
        classify(&core, false)
    } else {
        contained_kind(&core)
    }
    .unwrap_or_else(error_reply);
    json!({"core": core, "seconds": seconds, "classification": classification})
}

pub(super) fn classify(command: &[String], resolved: bool) -> Result<Value, RestrictedPytestError> {
    let flags = contained_kind(command)?;
    let runner = crate::contained_program_kind::runner(&flags, resolved).ok_or_else(|| {
        RestrictedPytestError::new(
            "pytest_restricted_invalid_command",
            "Invalid program classification.",
        )
    })?;
    Ok(json!({"runner": runner}))
}

pub(super) fn split_reply(input: &Value, command: &[String]) -> Value {
    let drop_data = input
        .get("drop_data")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let (core_index, assignments, dropped_data) = command_prefix_split(command, drop_data);
    let assignments: Vec<Value> = assignments
        .into_iter()
        .map(|(name, value)| json!([name, value]))
        .collect();
    let mut reply = json!({
        "core_index": core_index,
        "assignments": assignments,
        "dropped_data": dropped_data,
    });
    if input.get("program_preflight").and_then(Value::as_bool) == Some(true) {
        reply["preflight"] = preflight(&command[core_index..], false);
    }
    reply
}
