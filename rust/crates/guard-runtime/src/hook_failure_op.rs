//! `hook_failure` -- the fixed fail-closed answer a hook gets when review
//! cannot finish, per harness and event.
//!
//! `{"harness", "event_name", "reason"}` answers `{"document", "exit_code"}`:
//! the compact ASCII JSON document the harness reads, without a trailing
//! newline, and the exit status that goes with it. A tool, permission or prompt event is denied in the harness's own
//! envelope; an event that only observes finished activity gets a payload that
//! authorizes nothing. Nothing here reads a verdict or authorizes an action.
//!
//! A harness whose hook reads its refusal from stderr (Muse's CLI edge) adds
//! `"stderr": true` and gets `{"document": "", "stderr", "exit_code"}`: the
//! reason and exit 2 for an event that decides whether something runs (a
//! tool call, a permission request or a prompt), and silence with exit 0 for
//! one that only reports on finished work, where exit 2 on `Stop` would keep
//! the agent from stopping.
//!
//! The per-harness shapes are `bounded_hook_bridge_render::failure_payload`,
//! the table the bounded bridge writes itself. Grok answers in the decision
//! envelope OpenClaw uses, and keeps its observe events silent.

use guard_command::hook_responses::fail_closed::cli_bridge_outage;
use guard_contracts::GuardAction;
use serde_json::{json, Map, Value};

use crate::bounded_hook_bridge_render::failure_output_for;
use crate::claude_hook_bridge_render::py_strip;
use crate::hook_fail_closed_envelopes::{contract, envelope, event_kind};
use crate::runner_authority_op::{KindResult, ERR_INVALID};

const GROK_OBSERVE_EVENTS: [&str; 6] = [
    "sessionstart",
    "sessionend",
    "subagentstart",
    "subagentstop",
    "posttooluse",
    "permissiondenied",
];
pub(crate) const RUNTIME_MISSING: &str =
    "HOL Guard's native runtime is missing, so Guard blocked this hook. Run `hol-guard repair`.";
const BRIDGE_BLOCK_REASON: &str = "HOL Guard blocked this action.";
const RENDER_FAILURE_REASON: &str =
    "HOL Guard could not complete a trusted hook decision. Retry or repair Guard from a terminal.";

pub(crate) fn dispatch(args: &Value) -> KindResult {
    let fields = args.as_object().ok_or(ERR_INVALID)?;
    let on_stderr = match fields.get("stderr") {
        None => false,
        Some(Value::Bool(on_stderr)) => *on_stderr,
        Some(_) => return Err(ERR_INVALID),
    };
    let optional_count = usize::from(fields.contains_key("stderr"))
        + usize::from(fields.contains_key("prompt_reason"))
        + usize::from(fields.contains_key("reason_code"));
    if fields.len() != 3 + optional_count {
        return Err(ERR_INVALID);
    }
    let harness = text(fields, "harness")?;
    let event_name = text(fields, "event_name")?;
    let reason = text(fields, "reason")?;
    let reason_code = fields
        .get("reason_code")
        .map(|value| value.as_str().ok_or(ERR_INVALID))
        .transpose()?;
    let reason = match fields.get("prompt_reason") {
        None => reason,
        Some(Value::String(prompt)) if !on_stderr && reason_code.is_some() => {
            if reason_field(&event_kind(contract(), event_name)) == "prompt_reason" {
                prompt.as_str()
            } else {
                reason
            }
        }
        _ => return Err(ERR_INVALID),
    };
    if on_stderr {
        let (stderr, exit_code) = stderr_failure(event_name, reason);
        return Ok(json!({ "document": "", "stderr": stderr, "exit_code": exit_code }));
    }
    let (document, exit_code) = failure(harness, event_name, reason, reason_code);
    Ok(json!({ "document": document, "exit_code": exit_code }))
}

/// Deliver the fixed refusal when the resident received a reviewed CLI
/// answer but could not render it. This needs no new review or render call.
pub(crate) fn cli_delivery_failure(
    harness: &str,
    event_name: &str,
    response_empty: bool,
    named_home: bool,
) -> Map<String, Value> {
    let (stdout, stderr, exit_code) = match cli_bridge_outage(harness).map(bridge_failure) {
        Some(("stderr", reason)) => {
            let (stderr, exit_code) = stderr_failure(event_name, reason);
            (String::new(), stderr, exit_code)
        }
        Some((_, reason)) => {
            let (stdout, exit_code) = failure(
                harness,
                event_name,
                reason,
                Some("native_hook_render_unavailable"),
            );
            (stdout, "", exit_code)
        }
        None => cli_document_failure(harness, event_name, response_empty, named_home),
    };
    Map::from_iter([
        ("stdout".to_owned(), json!(stdout)),
        ("stderr".to_owned(), json!(stderr)),
        ("exit_code".to_owned(), json!(exit_code)),
    ])
}

fn bridge_failure(mode: &str) -> (&'static str, &'static str) {
    match mode {
        "block_stderr" => ("stderr", BRIDGE_BLOCK_REASON),
        "block_document" => ("document", BRIDGE_BLOCK_REASON),
        _ => ("document", RENDER_FAILURE_REASON),
    }
}

/// Frozen launchers may have no remaining budget for a renderer. Project
/// their final transport and the exact stderr exit status from the live rules.
pub(crate) fn offline_delivery() -> Value {
    let mut bridges = Map::new();
    let mut requests = Map::new();
    for mode in contract()["cli_bridge_outage"]
        .as_object()
        .expect("bridge outage table")
        .values()
    {
        let mode = mode.as_str().expect("bridge mode");
        let (channel, reason) = bridge_failure(mode);
        bridges.insert(mode.to_owned(), json!([channel, reason]));
        let args = if channel == "stderr" {
            json!({"reason": reason, "stderr": true})
        } else {
            json!({"reason": reason, "reason_code": "native_hook_render_unavailable"})
        };
        requests.insert(mode.to_owned(), args);
    }
    let mut stderr = Map::new();
    let mut reasons = Map::new();
    for event in [
        "PreToolUse",
        "PermissionRequest",
        "UserPromptSubmit",
        "Stop",
    ] {
        let kind = guard_command::hook_responses::fail_closed::event_kind(event);
        reasons.insert(kind.to_owned(), json!(reason_field(kind)));
        stderr.insert(
            kind.to_owned(),
            json!(stderr_failure(event, RUNTIME_MISSING)),
        );
    }
    use crate::hook_payload_facts_op::{PASSIVE_EVENTS, PASSIVE_PREFIX};
    let row = |event: &str| {
        [true, false].map(|empty| match document_action(event, empty) {
            None => "silent",
            Some(GuardAction::Allow) => "observe",
            Some(_) => "pause",
        })
    };
    let events: Map<String, Value> = PASSIVE_EVENTS
        .iter()
        .map(|&event| (event.into(), json!(row(event))))
        .collect();
    json!({
        "requests": requests, "runtime_missing": RUNTIME_MISSING,
        "stored_commands": crate::bounded_hook_bridge::stored_commands(),
        "bridges": bridges, "stderr": stderr, "reason_fields": reasons,
        "documents": {
            "statuses": {
                "silent": {"*": {"*": null}},
                "observe": crate::hook_decision_directive::document_status_rows(GuardAction::Allow),
                "pause": crate::hook_decision_directive::document_status_rows(GuardAction::Block)
            },
            "events": events,
            "prefixes": {(PASSIVE_PREFIX): row(PASSIVE_PREFIX)},
            "default": row("unknown")
        }
    })
}

fn reason_field(kind: &str) -> &'static str {
    if kind == "prompt" {
        "prompt_reason"
    } else {
        "reason"
    }
}

fn document_action(event_name: &str, response_empty: bool) -> Option<GuardAction> {
    let facts = Map::from_iter([("event".to_owned(), json!(event_name))]);
    if crate::hook_payload_facts_op::availability_response(&facts)["pauses"] == true {
        Some(GuardAction::Block)
    } else if response_empty {
        None
    } else {
        Some(GuardAction::Allow)
    }
}

fn cli_document_failure(
    harness: &str,
    event_name: &str,
    response_empty: bool,
    named_home: bool,
) -> (String, &'static str, i32) {
    let Some(action) = document_action(event_name, response_empty) else {
        return (String::new(), "", 0);
    };
    let contract = contract();
    let kind = event_kind(contract, event_name);
    let defaults = &contract["defaults"];
    let reason = defaults[reason_field(&kind)]
        .as_str()
        .expect("default hook failure reason");
    let reason_code = defaults["reason_code"].as_str().expect("hook failure code");
    let stdout = if named_home {
        failure(harness, event_name, reason, Some(reason_code)).0
    } else {
        ascii_json(&envelope(
            &kind,
            harness,
            &[
                ("$reason", reason),
                ("$reason_code", reason_code),
                ("$event_name", event_name),
            ],
        ))
    };
    let exit_code = crate::hook_decision_directive::document_status(harness, action, event_name);
    (stdout, "", exit_code)
}

fn stderr_failure<'a>(event_name: &str, reason: &'a str) -> (&'a str, i32) {
    if is_deciding_event(event_name) {
        (reason, 2)
    } else {
        ("", 0)
    }
}

pub(crate) fn is_deciding_event(event_name: &str) -> bool {
    matches!(
        guard_command::hook_responses::fail_closed::event_kind(event_name),
        "pre_tool" | "permission" | "prompt"
    )
}

fn text<'a>(fields: &'a Map<String, Value>, key: &str) -> Result<&'a str, &'static str> {
    fields.get(key).and_then(Value::as_str).ok_or(ERR_INVALID)
}

/// The document and exit status for a hook whose review could not finish.
fn failure(
    harness: &str,
    event_name: &str,
    reason: &str,
    reason_code: Option<&str>,
) -> (String, i32) {
    if harness == "grok" {
        let compact: String = py_strip(event_name)
            .to_lowercase()
            .chars()
            .filter(|character| *character != '_' && *character != '-')
            .collect();
        if GROK_OBSERVE_EVENTS.contains(&compact.as_str()) {
            return ("{}".to_owned(), 0);
        }
    }
    // Grok reads the decision envelope OpenClaw reads.
    let shape = if harness == "grok" {
        "openclaw"
    } else {
        harness
    };
    if reason_code.is_none() {
        let (mut document, exit_code) = failure_output_for(shape, event_name, reason, false);
        if document.ends_with('\n') {
            document.pop();
        }
        return (document, exit_code);
    }
    let contract = contract();
    let kind = event_kind(contract, event_name);
    let prompt = kind == "prompt";
    let effective_reason = if prompt {
        if reason.is_empty() {
            contract["defaults"]["prompt_reason"]
                .as_str()
                .unwrap_or(reason)
        } else {
            reason
        }
    } else {
        reason
    };
    let effective_code = if prompt {
        "native_prompt_unavailable"
    } else {
        reason_code.unwrap_or("native_hook_render_unavailable")
    };
    let document = envelope(
        &kind,
        harness,
        &[
            ("$reason", effective_reason),
            ("$reason_code", effective_code),
            ("$event_name", event_name),
        ],
    );
    let rendered = ascii_json(&document);
    if !rendered.is_empty() {
        let (_, exit_code) = failure_output_for(shape, event_name, effective_reason, false);
        return (rendered, exit_code);
    }
    let (mut fallback, exit_code) = failure_output_for(shape, event_name, effective_reason, false);
    if fallback.ends_with('\n') {
        fallback.pop();
    }
    (fallback, exit_code)
}

fn ascii_json(value: &Value) -> String {
    let raw = serde_json::to_string(value).unwrap_or_default();
    let mut output = String::with_capacity(raw.len());
    for character in raw.chars() {
        if character.is_ascii() {
            output.push(character);
        } else {
            let code = character as u32;
            if code <= 0xffff {
                output.push_str(&format!("\\u{code:04x}"));
            } else {
                let value = code - 0x1_0000;
                let high = 0xd800 + (value >> 10);
                let low = 0xdc00 + (value & 0x3ff);
                output.push_str(&format!("\\u{high:04x}\\u{low:04x}"));
            }
        }
    }
    output
}

#[cfg(test)]
#[path = "hook_failure_op_tests.rs"]
mod tests;
