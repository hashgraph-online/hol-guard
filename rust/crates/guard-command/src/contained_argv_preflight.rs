//! A command's inert prefix split and optional contained program preflight.

use super::contained_kind;
use crate::contained_prefix::command_prefix_split;
use crate::contained_run_prefix::run_prefix_peel;
use crate::restricted_command::error_reply;
use serde_json::{json, Value};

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
        let (core, seconds) = run_prefix_peel(&command[core_index..]);
        // Keep the clock even on rejection. A live workspace receipt
        // can still run the original command under that same timeout.
        let classification = contained_kind(&core).unwrap_or_else(error_reply);
        reply["preflight"] = json!({
            "core": core,
            "seconds": seconds,
            "classification": classification,
        });
    }
    reply
}
