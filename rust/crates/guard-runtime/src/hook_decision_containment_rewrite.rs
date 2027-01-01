//! `HookDecide` `containment_rewrite` — the rewrite of a rendered PreToolUse
//! receipt into Guard's contained execution sink.
//!
//! When `containment_sink` names a profile, the resident writes a private
//! snapshot of the call and answers with an allow whose `updatedInput` runs
//! `guard execute-contained-test` on it, pinned by the snapshot's digest. The
//! snapshot sits in an owner-only directory under the temporary directory,
//! or on Windows under the profile's local temporary directory, which the
//! sink reads from whatever `TEMP` the harness shell sets. The transport only
//! names the argv that starts Guard's CLI.
//!
//! The sink rechecks native authority before it runs anything. A call whose
//! snapshot cannot be written or whose command cannot be quoted keeps its
//! receipt, so nothing here allows a call the sink would not run.
//!
//! A call the runtime's own sink reproduces runs there, as the resident's
//! direct answer already does, whether the edge or the resident rewrites it.
//! Cursor keeps Guard's sink unless its probe's scope admits the runtime's:
//! its `beforeShellExecution` admits that argv alone. A rewrite asked for
//! another host than the resident's keeps Guard's sink, since the runtime's
//! sink runs only this host's sandbox.

use guard_contracts::{ContainmentRewriteInputsV1, ContainmentRewriteV1, ContainmentSinkInputsV1};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::codex_hook_bridge::contain::{discard, resolved_workspace, write_snapshot};
use crate::contained_test_request::{other_sink, OTHER_SINK, OTHER_SINK_COMMAND};
use crate::hook_decision_containment_route::{containment_sink, host_platform};
#[cfg(unix)]
use crate::hook_direct::contained::only_the_runtime_sink_launches;
use crate::hook_direct::contained::{
    native_sink, session_view, unprojected_sink_command, NativeSink,
};

const REQUEST_SCHEMA: &str = "guard-contained-test-request.v1";
const MAX_REQUEST_BYTES: usize = 1_048_576;
const ROUTED_REASON: &str = "native_contained_execution_routed";
/// Codex on Windows may run the sink in PowerShell or Git Bash; every other
/// harness runs it in a POSIX shell.
const BRIDGE_HARNESS: &str = "codex";
/// Cursor's shell check admits the runtime's sink only for a probe its own
/// scope routes, which the resident cannot see.
const CURSOR: &str = "cursor";

pub(crate) fn containment_rewrite(
    inputs: &ContainmentRewriteInputsV1,
) -> Result<ContainmentRewriteV1, String> {
    let native = (inputs.harness != CURSOR && inputs.platform == host_platform())
        .then_some(native_sink as NativeSink);
    containment_rewrite_with(inputs, native)
}

/// `containment_rewrite`, running a call the runtime's own sink reproduces
/// there when `native` is given.
pub(crate) fn containment_rewrite_with(
    inputs: &ContainmentRewriteInputsV1,
    native: Option<NativeSink>,
) -> Result<ContainmentRewriteV1, String> {
    let sink = containment_sink(&sink_inputs(inputs))?;
    let response = match sink.profile {
        Some(_) => rewrite(inputs, native),
        None => None,
    };
    Ok(ContainmentRewriteV1 {
        profile: sink.profile,
        kept_because: sink.kept_because,
        response,
    })
}

fn sink_inputs(inputs: &ContainmentRewriteInputsV1) -> ContainmentSinkInputsV1 {
    ContainmentSinkInputsV1 {
        harness: inputs.harness.clone(),
        platform: inputs.platform.clone(),
        bridge: inputs.bridge,
        receipt_only: inputs.receipt_only,
        event_name: inputs.event_name.clone(),
        tool_name: inputs.tool_name.clone(),
        command_is_text: inputs
            .tool_input
            .get("command")
            .is_some_and(Value::is_string),
        decision: inputs.decision.clone(),
        policy_action: inputs.policy_action.clone(),
        reason_code: inputs.reason_code.clone(),
        required_execution_profile: inputs.required_execution_profile.clone(),
        observe_mode: inputs.observe_mode,
    }
}

/// The allow that runs the call in the sink, with its snapshot written, or
/// `None` with nothing left behind.
fn rewrite(inputs: &ContainmentRewriteInputsV1, native: Option<NativeSink>) -> Option<Value> {
    let original = inputs.tool_input.as_object()?;
    // The snapshot runs pytest with quieter output; the sink judges that
    // command again before it runs it.
    let quiet = crate::contained_quiet_pytest::quiet_pytest(original);
    let original = quiet.as_ref().unwrap_or(original);
    if inputs.sink_command.is_empty() {
        return None;
    }
    let workspace = resolved_workspace(inputs.workspace.as_deref()?)?;
    let mut document = json!({
        "schema": REQUEST_SCHEMA,
        "workspace": workspace,
        "payload": {
            "hook_event_name": "PreToolUse",
            "tool_name": "bash",
            "tool_input": original,
            "cwd": workspace,
            "session_id": inputs.session_id,
            "tool_call_id": inputs.tool_call_id,
        },
    });
    let serialize = |document: &Value| {
        serde_json::to_vec(document)
            .ok()
            .filter(|bytes| bytes.len() <= MAX_REQUEST_BYTES)
    };
    let mut serialized = serialize(&document)?;
    // The receipt's facts, as the direct route hands them to the sink's
    // shape check; a read-only route is matched on all of them.
    let answer = json!({
        "decision": inputs.decision,
        "policy_action": inputs.policy_action,
        "reason_code": inputs.reason_code,
        "required_execution_profile": inputs.required_execution_profile,
        "observe_mode": inputs.observe_mode,
        "reason": inputs.reason,
        "command_binding_digest": inputs.command_binding_digest,
    });
    let session = inputs.session_id.as_str();
    let _view = session_view(
        &inputs.guard_home,
        &inputs.harness,
        session,
        &workspace,
        &inputs.home,
    );
    let native = native.and_then(|native| {
        unprojected_sink_command(&answer, original, &workspace, &inputs.home, native)
    });
    // Cursor's probe can lack the runtime's sink, and Guard's own sink would
    // end this call instead of running it. An unrewritten probe answers
    // Cursor with a plain allow, so its shell check, which contained entry
    // never touches, decides the command as it does with entry off.
    #[cfg(unix)]
    if native.is_none()
        && inputs.harness == CURSOR
        && only_the_runtime_sink_launches(&answer, original, &workspace, &inputs.home)
    {
        return None;
    }
    let mut other = inputs.sink_command.clone();
    other.extend(OTHER_SINK_COMMAND.map(str::to_owned));
    // The runtime's Windows sink hands a list it cannot box to Guard's other
    // one, so the snapshot names that sink. A call whose snapshot cannot name it
    // goes to the other sink at once.
    let native = native.filter(|_| {
        !cfg!(windows) || {
            document[OTHER_SINK] = json!(other);
            other_sink(&document[OTHER_SINK])
                .and_then(|_| serialize(&document))
                .map(|named| serialized = named)
                .is_some()
        }
    });
    let request = write_snapshot(&serialized)?;
    let Some(request_text) = request.to_str().map(str::to_owned) else {
        discard(&request);
        return None;
    };
    let digest = hex::encode(Sha256::digest(&serialized));
    let mut command = native.unwrap_or(other);
    command.extend(
        [
            "--harness",
            &inputs.harness,
            "--guard-home",
            &inputs.guard_home,
            "--workspace",
            &workspace,
            "--request-file",
            &request_text,
            "--request-sha256",
            &digest,
            "--home",
            &inputs.home,
        ]
        .map(str::to_owned),
    );
    let Some(joined) = shell_join(&inputs.harness, &command) else {
        discard(&request);
        return None;
    };
    let response = routed_response(original, joined);
    if !routed_shape(&response, original) {
        discard(&request);
        return None;
    }
    Some(response)
}

/// The sink command line as the harness's shell reads it.
fn shell_join(harness: &str, command: &[String]) -> Option<String> {
    if harness == BRIDGE_HARNESS {
        return crate::codex_hook_bridge::contain::shell_join(command);
    }
    Some(crate::mcp_proxy_shlex::join(command))
}

fn routed_response(original: &Map<String, Value>, joined: String) -> Value {
    let mut updated = original.clone();
    updated.insert("command".to_owned(), Value::String(joined));
    json!({
        "policy_action": "allow",
        "reason_code": ROUTED_REASON,
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "updatedInput": updated,
        },
    })
}

/// Prove the harness response keeps every input field and only replaces the
/// command with the contained sink invocation. This is the semantic proof
/// consumed by the hook edge. Python transports the already-proven response.
pub(crate) fn routed_shape(routed: &Value, original: &Map<String, Value>) -> bool {
    let Some(routed) = routed.as_object() else {
        return false;
    };
    if routed.len() != 3
        || routed.get("policy_action").and_then(Value::as_str) != Some("allow")
        || routed.get("reason_code").and_then(Value::as_str) != Some(ROUTED_REASON)
    {
        return false;
    }
    let Some(output) = routed.get("hookSpecificOutput").and_then(Value::as_object) else {
        return false;
    };
    if output.len() != 3
        || output.get("hookEventName").and_then(Value::as_str) != Some("PreToolUse")
        || output.get("permissionDecision").and_then(Value::as_str) != Some("allow")
    {
        return false;
    }
    let Some(updated) = output.get("updatedInput").and_then(Value::as_object) else {
        return false;
    };
    if !updated.get("command").is_some_and(Value::is_string) {
        return false;
    }
    let mut normalized = updated.clone();
    normalized.insert("command".to_owned(), Value::Null);
    let mut expected = original.clone();
    expected.insert("command".to_owned(), Value::Null);
    normalized == expected
}

#[cfg(all(test, unix))]
#[path = "hook_decision_containment_rewrite_tests.rs"]
mod tests;
