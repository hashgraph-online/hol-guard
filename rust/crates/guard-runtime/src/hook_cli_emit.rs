//! `emit_hook_review` from `commands_hook_native_authority.py`: how the
//! `hol-guard hook` command reads the daemon's answer to one hook.
//!
//! A harness whose bounded bridge prints this command's output as is gets
//! the answer reshaped into its own wire format, the stdout, stderr and exit
//! status the bridge would write. Every other harness reads the daemon's
//! document itself: the resident names the policy action that decides its
//! exit status and, when the caller asks for it, prints that document with
//! secrets masked and the signed approval link intact, with the exit status
//! the harness expects. Nothing here decides a verdict: the daemon already
//! did, and this reads which one it gave.

use std::io::Read;
use std::path::Path;

use guard_command::hook_responses::{hermes, Object};
use guard_contracts::{GuardAction, MAX_NATIVE_RESPONSE_BYTES};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::bounded_hook_bridge::muse::render_muse_document;
use crate::bounded_hook_bridge_hermes::render_hermes_decision;
use crate::bounded_hook_bridge_render::{
    canonical_event_token, consistent_native_response, daemon_response_to_native,
    is_permission_event, member, policy_action_from_daemon, rendered, Rendered,
};
use crate::claude_hook_bridge_render::py_strip;
use crate::hook_cli_emit_redaction::redacted_hook_document;
use crate::hook_failure_op::cli_delivery_failure;
use crate::pyjson::{self, PyVal};

// Leave room in the resident's bounded response for the schema, request ID,
// and digest alongside the printed document.
const CLI_EMIT_DOCUMENT_BUDGET_BYTES: usize = MAX_NATIVE_RESPONSE_BYTES - 128 * 1024;
pub(crate) const CLI_COMMAND: &str = "hook-cli-emit";
pub(crate) const CLI_FEATURE: &str = "native-hook-cli-emit-standalone-v1";
pub(crate) const DELIVERY_FAILED_FEATURE: &str = "native-hook-cli-emit-delivery-failed-v1";

fn accepts_loss_marker(bridge: bool, document: bool, delivery: bool) -> bool {
    !bridge && document && delivery
}

/// Package the same delivery modes for the transport. Older residents can
/// render the settled answer without the stderr channel. Only the read-only
/// standalone renderer may upgrade that answer, never another review.
pub(crate) fn transport() -> Value {
    let modes = [false, true].map(|bridge| {
        [false, true].map(|document| {
            [false, true].map(|delivery| {
                let mut flags = Object::new();
                for (name, enabled) in [
                    ("bridge", bridge),
                    ("document", document),
                    ("deliver_failure", document && delivery),
                ] {
                    if enabled {
                        flags.insert(name.to_owned(), Value::Bool(true));
                    }
                }
                json!({
                    "params": flags,
                    "marker": accepts_loss_marker(bridge, document, delivery),
                    "upgrade": document && delivery,
                })
            })
        })
    });
    json!({
        "modes": modes,
        "feature": CLI_FEATURE,
        "command": CLI_COMMAND,
        "marker_features": [DELIVERY_FAILED_FEATURE],
        "output_limit": MAX_NATIVE_RESPONSE_BYTES,
        "timeout_ms": 250,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StandaloneRequest {
    harness: String,
    params: Object,
}

/// Render a settled answer when a running older resident uses the old wire format.
pub(crate) fn run_cli(reader: impl Read) -> Result<Object, String> {
    let limit = guard_contracts::HOOK_RENDER_CLI_EMIT_MAX_BYTES;
    let mut bytes = Vec::new();
    reader
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "native_hook_render_request_unreadable".to_owned())?;
    if bytes.len() > limit {
        return Err("native_hook_render_request_too_large".to_owned());
    }
    let request: StandaloneRequest =
        serde_json::from_slice(&bytes).map_err(|_| "native_hook_render_invalid".to_owned())?;
    render_request(&request.harness, &request.params).map_err(str::to_owned)
}

pub(crate) fn render_request(harness: &str, params: &Object) -> Result<Object, &'static str> {
    let event_name = params
        .get("event_name")
        .and_then(Value::as_str)
        .ok_or("native_hook_render_invalid")?;
    // Name the caller's store so a recovery line repairs that install.
    let guard_home = params
        .get("guard_home")
        .and_then(Value::as_str)
        .map(Path::new);
    // A bounded bridge prints the harness's own wire format for every harness.
    let bridge = params
        .get("bridge")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    // Callers that print their own document still read the policy action alone.
    let printed = params
        .get("document")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        .then(|| PrintedDocument {
            home_dir: params.get("home_dir").and_then(Value::as_str),
        });
    let deliver = accepts_loss_marker(
        bridge,
        printed.is_some(),
        params.get("deliver_failure") == Some(&Value::Bool(true)),
    );
    // The transport cannot carry a cyclic or over-budget answer. Never
    // interpret that loss as an empty (potentially silent) document.
    if params.get("delivery_failed") == Some(&Value::Bool(true)) {
        if !deliver || params.contains_key("response_json") {
            return Err("native_hook_render_invalid");
        }
        return bounded_document(cli_delivery_failure(
            harness,
            event_name,
            false,
            guard_home.is_some(),
        ));
    }
    let response_json = params
        .get("response_json")
        .and_then(Value::as_str)
        .ok_or("native_hook_render_invalid")?;
    let result = match printed {
        Some(printed) => cli_hook_emit_printed_document(
            harness,
            event_name,
            response_json,
            guard_home,
            bridge,
            &printed,
        ),
        None => cli_hook_emit_document(harness, event_name, response_json, guard_home, bridge),
    }
    .ok_or("native_hook_render_unrenderable")
    .and_then(bounded_document)
    .map(|mut document| {
        if deliver {
            document.entry("stderr").or_insert_with(|| json!(""));
        }
        document
    });
    result.or_else(|error| {
        if !deliver {
            return Err(error);
        }
        bounded_document(cli_delivery_failure(
            harness,
            event_name,
            response_json == "{}",
            guard_home.is_some(),
        ))
    })
}

fn bounded_document(document: Object) -> Result<Object, &'static str> {
    if serde_json::to_vec(&document).map_or(usize::MAX, |bytes| bytes.len())
        > CLI_EMIT_DOCUMENT_BUDGET_BYTES
    {
        return Err("native_hook_render_document_too_large");
    }
    Ok(document)
}

/// The compact spellings `is_grok_observe_only_event` reads as an event
/// Grok reports but cannot reject.
const GROK_OBSERVE_ONLY_EVENTS: [&str; 8] = [
    "sessionstart",
    "sessionend",
    "subagentstart",
    "subagentstop",
    "subagentend",
    "posttooluse",
    "posttoolusefailure",
    "permissiondenied",
];

fn grok_observe_only(event_name: &str) -> bool {
    let compact = py_strip(event_name)
        .chars()
        .filter(|character| *character != '_' && *character != '-')
        .collect::<String>()
        .to_lowercase();
    GROK_OBSERVE_ONLY_EVENTS.contains(&compact.as_str())
}

fn has_key(entries: &[(String, PyVal)], key: &str) -> bool {
    member(entries, key).is_some()
}

/// What a bridge-rendered harness reads: `None` when the answer carries a
/// value Python would render through `repr`, which the caller fails closed.
/// `bridge` is the Python bounded bridge printing the daemon's hook answer,
/// which writes Copilot's answer through the generic renderer as the native
/// bridge does.
fn bridge_output(
    harness: &str,
    event_name: &str,
    response: &[(String, PyVal)],
    unmap: bool,
    guard_home: Option<&Path>,
    bridge: bool,
) -> Option<Rendered> {
    if harness == "muse" || (!bridge && harness == "hermes") {
        // The old CLI received a JSON object from the resident. It could not
        // render an object with a lone surrogate in a key or value.
        if !bridge && unmap {
            return None;
        }
        let Value::Object(response) = PyVal::Dict(response.to_vec()).to_json()? else {
            return None;
        };
        return Some(if harness == "muse" {
            render_muse_document(&response, event_name, unmap)
        } else {
            let (action, reason) = hermes::policy_from_response(&response);
            render_hermes_decision(&action, reason, unmap)
        });
    }
    if !bridge
        && harness == "copilot"
        && has_key(response, "behavior")
        && is_permission_event(event_name)
    {
        // Already Copilot's permission wire document (its fail-safe deny
        // among them); the generic renderer would drop the fields it reads.
        return Some(rendered(response, String::new(), 0, unmap));
    }
    if harness == "grok" && response.is_empty() {
        // An empty answer to an event Grok cannot reject, or to a prompt,
        // carries no decision; an empty object lets the turn go on.
        let event = canonical_event_token(event_name).unwrap_or_else(|| event_name.to_owned());
        if grok_observe_only(&event) || event == "UserPromptSubmit" {
            return Some(Rendered {
                stdout: "{}".to_owned(),
                stderr: String::new(),
                exit_code: 0,
            });
        }
    }
    daemon_response_to_native(response, harness, event_name, unmap, guard_home)
}

/// The policy action a non-bridge harness's exit status follows. A notice
/// or dialog answer names no policy action; its envelope's own decision is
/// the verdict, so context alone never reads as a block.
fn exit_policy_action(harness: &str, event_name: &str, response: &[(String, PyVal)]) -> String {
    let envelope = has_key(response, "hookSpecificOutput") || has_key(response, "decision");
    if !has_key(response, "policy_action") && envelope {
        consistent_native_response(response, harness, event_name).1
    } else {
        policy_action_from_daemon(response, event_name)
    }
}

/// What the caller prints for a harness that reads the daemon's document.
pub(crate) struct PrintedDocument<'a> {
    /// The caller's `Path.home()`, whose prefix the document shortens to
    /// `~`; `None` when the caller has no home.
    pub(crate) home_dir: Option<&'a str>,
}

/// The `cli_hook_emit` document for `harness` (canonical) and the daemon's
/// answer as compact JSON text. `None` for text that is not one JSON object
/// or an answer the bridge renderer cannot reproduce. `guard_home` is the
/// store the caller's command names, so an authority block's recovery line
/// names that store too; `None` leaves the bare command the default home
/// already answers. `bridge` asks for the bounded bridge's own output for
/// any harness: that bridge prints what the harness reads, whichever
/// harness it is.
pub(crate) fn cli_hook_emit_document(
    harness: &str,
    event_name: &str,
    response_json: &str,
    guard_home: Option<&Path>,
    bridge: bool,
) -> Option<Object> {
    cli_hook_emit(harness, event_name, response_json, guard_home, bridge, None)
}

/// `cli_hook_emit_document`, plus, for a harness that reads the daemon's
/// document, the redacted `stdout` the command prints and the `exit_code`
/// it returns. A bridge-rendered harness, or a `bridge` reading, answers as
/// `cli_hook_emit_document` does.
pub(crate) fn cli_hook_emit_printed_document(
    harness: &str,
    event_name: &str,
    response_json: &str,
    guard_home: Option<&Path>,
    bridge: bool,
    printed: &PrintedDocument<'_>,
) -> Option<Object> {
    cli_hook_emit(
        harness,
        event_name,
        response_json,
        guard_home,
        bridge,
        Some(printed),
    )
}

fn cli_hook_emit(
    harness: &str,
    event_name: &str,
    response_json: &str,
    guard_home: Option<&Path>,
    bridge: bool,
    printed: Option<&PrintedDocument<'_>>,
) -> Option<Object> {
    let parsed = pyjson::parse_mapping_lone_surrogates(response_json).ok()?;
    if parsed.mapped && parsed.collision {
        return None;
    }
    let response = parsed.value.as_dict()?;
    let mut document = Object::new();
    if !bridge && guard_command::hook_responses::fail_closed::cli_bridge_outage(harness).is_none() {
        let action = exit_policy_action(harness, event_name, response);
        if let Some(printed) = printed {
            if response.is_empty() {
                let fields = Object::from_iter([("event".to_owned(), json!(event_name))]);
                if crate::hook_payload_facts_op::availability_response(&fields)["pauses"] == false {
                    return Some(Object::from_iter([
                        ("stdout".to_owned(), json!("")),
                        ("stderr".to_owned(), json!("")),
                        ("exit_code".to_owned(), json!(0)),
                        ("policy_action".to_owned(), Value::String(action)),
                    ]));
                }
            }
            let stdout = redacted_hook_document(response, printed.home_dir, parsed.mapped);
            let verdict = GuardAction::from_canonical(&action).unwrap_or(GuardAction::Review);
            let exit_code =
                crate::hook_decision_directive::document_status(harness, verdict, event_name);
            document.insert("stdout".into(), Value::String(stdout));
            document.insert("exit_code".into(), json!(exit_code));
        }
        document.insert("policy_action".into(), Value::String(action));
        return Some(document);
    }
    let output = bridge_output(
        harness,
        event_name,
        response,
        parsed.mapped,
        guard_home,
        bridge,
    )?;
    document.insert("stdout".into(), Value::String(output.stdout));
    document.insert("stderr".into(), Value::String(output.stderr));
    document.insert("exit_code".into(), json!(output.exit_code));
    Some(document)
}

#[cfg(test)]
#[path = "hook_cli_emit_tests.rs"]
mod tests;
