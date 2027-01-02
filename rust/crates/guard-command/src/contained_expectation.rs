//! `contained_expectation` operation: the containment reason and execution
//! profile a contained run's receipt must carry once its planner has run.
//! Ported from the expectation table in `run_authorized_contained_test`.
//!
//! `{"kind", "plan_profile", "command"}` answers `{"reason", "profile"}`.
//! `kind` names the planner `contained_kind` chose: `inline_eval`,
//! `node_tool`, `git`, `vitest`, `node_test` or `pytest`. `plan_profile` is
//! the profile the inline-evaluation or Node tool planner settled on, and is
//! `null` for the others. `command` is the planned argv; only its program name
//! is read, to tell Bun evaluation from Node evaluation. An optional
//! `check` binds one live receipt to its role in the planned execution.
//!
//! The profile comes from the hook's own reason table, so the receipt the sink
//! waits for is the one the hook renders for the same reason. A kind and plan
//! profile that do not belong together answer an error, and the sink refuses
//! the run rather than guessing a reason.

use serde_json::{json, Map, Value};

use crate::contained_argv::program_name;
use crate::restricted_command::RestrictedPytestError;

/// `search_path` rides on every restricted request the Python transport sends;
/// this operation never reads it.
const FIELDS: [&str; 6] = [
    "check",
    "kind",
    "plan_profile",
    "command",
    "search_path",
    "step",
];
const INVALID: &str = "contained_expectation_invalid";

fn invalid() -> RestrictedPytestError {
    RestrictedPytestError::new(INVALID, "Invalid contained run expectation request.")
}

/// A wrapper may be peeled only under an active containment requirement.
/// The planner still checks the exact profile before launching its core.
pub fn contained_receipt(receipt: &Map<String, Value>) -> bool {
    active(receipt)
        && receipt.get("decision").and_then(Value::as_str) == Some("deny")
        && receipt.get("policy_action").and_then(Value::as_str) == Some("sandbox-required")
        && receipt
            .get("required_execution_profile")
            .is_some_and(Value::is_string)
}

fn active(receipt: &Map<String, Value>) -> bool {
    matches!(receipt.get("observe_mode"), None | Some(Value::Bool(false)))
}

/// A workspace launch additionally binds the command to its evidence.
pub fn workspace_receipt(receipt: &Map<String, Value>) -> bool {
    let reason = "native_workspace_containment_required";
    contained_receipt(receipt)
        && receipt.get("reason_code").and_then(Value::as_str) == Some(reason)
        && receipt
            .get("required_execution_profile")
            .and_then(Value::as_str)
            == crate::hook_responses::contained_execution_profile(reason)
        && receipt
            .get("command_binding_digest")
            .and_then(Value::as_str)
            .is_some_and(|digest| !digest.is_empty())
}

/// The execution boundary named by a live workspace receipt.
///
/// Windows also steps a list on the live tree, each run in its own sandbox. A
/// list that entered unproven never runs that way: `boxed` says it runs whole
/// on a private copy or not at all.
pub fn workspace_chain(receipt: &Map<String, Value>) -> Option<&'static str> {
    use crate::contained_entry::UNFINISHED_ENTRY_REASON;
    use crate::pretool::{
        CONTAINED_PUBLISH_REASON, CONTAINED_WORKTREE_ADD_REASON, CONTAINED_WRITTEN_SCRIPT_REASON,
        ENTRY_REASON_TEXT,
    };
    workspace_receipt(receipt).then(|| match receipt.get("reason").and_then(Value::as_str) {
        Some(CONTAINED_PUBLISH_REASON) => "publish",
        Some(CONTAINED_WORKTREE_ADD_REASON) => "worktree",
        Some(ENTRY_REASON_TEXT | UNFINISHED_ENTRY_REASON) if cfg!(windows) => "boxed",
        Some(CONTAINED_WRITTEN_SCRIPT_REASON) => "written",
        _ => "sandbox",
    })
}

/// An incomplete entry check cannot authorize a launch.
pub fn unfinished(receipt: &Map<String, Value>) -> bool {
    receipt.get("reason").and_then(Value::as_str)
        == Some(crate::contained_entry::UNFINISHED_ENTRY_REASON)
}

/// Only a completed first check pins the digest for the finished second check.
pub fn evidence_changed(first: &Map<String, Value>, current: &Map<String, Value>) -> bool {
    !unfinished(first)
        && current.get("command_binding_digest") != first.get("command_binding_digest")
}

/// Recheck both receipts, including the boundary around any host steps.
pub fn same_chain(current: &Map<String, Value>, first: &Map<String, Value>) -> bool {
    let (kind, now) = (workspace_chain(first), workspace_chain(current));
    // An unfinished first check only ran out of time before it could prove the
    // classifier's own route; the finished one here proves it, and the launch
    // still runs under the first receipt's stricter boundary.
    let settled = unfinished(first) && kind == Some("boxed") && now == Some("sandbox");
    kind.is_some()
        && (kind == now || settled)
        && !unfinished(current)
        && !evidence_changed(first, current)
}

// The packaged client forwards a digest instead of arbitrary reason text.
// Reconstruct only public constants affecting the launch decision.
fn projected(value: &Value) -> Result<Map<String, Value>, RestrictedPytestError> {
    use crate::pretool::{
        CONTAINED_PUBLISH_REASON, CONTAINED_WORKTREE_ADD_REASON, CONTAINED_WRITTEN_SCRIPT_REASON,
        ENTRY_REASON_TEXT,
    };
    use sha2::{Digest, Sha256};
    let mut receipt = value.as_object().ok_or_else(invalid)?.clone();
    if receipt.contains_key("reason") {
        return Err(invalid());
    }
    if let Some(hash) = receipt.remove("reason_sha256") {
        let hash = hash.as_str().ok_or_else(invalid)?;
        if hash.len() != 64
            || !hash
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(invalid());
        }
        for reason in [
            CONTAINED_PUBLISH_REASON,
            CONTAINED_WORKTREE_ADD_REASON,
            CONTAINED_WRITTEN_SCRIPT_REASON,
            crate::contained_entry::UNFINISHED_ENTRY_REASON,
            ENTRY_REASON_TEXT,
        ] {
            if hash == format!("{:x}", Sha256::digest(reason.as_bytes())) {
                receipt.insert("reason".into(), json!(reason));
                break;
            }
        }
    }
    Ok(receipt)
}

fn evidence(input: &Value) -> Result<&'static str, RestrictedPytestError> {
    let fields = input.as_object().ok_or_else(invalid)?;
    let current = projected(fields.get("current").ok_or_else(invalid)?)?;
    match fields.get("role").and_then(Value::as_str) {
        Some("chain") if fields.len() == 2 => Ok(workspace_chain(&current).unwrap_or("reject")),
        Some("recheck") if fields.len() == 3 => {
            let first = projected(fields.get("first").ok_or_else(invalid)?)?;
            Ok(if !workspace_receipt(&current) {
                "reject"
            } else if same_chain(&current, &first) {
                "same"
            } else {
                "changed"
            })
        }
        // Only Windows reader steps may proceed under any other stated warning.
        Some(role @ ("host" | "windows_reader")) if fields.len() == 2 => {
            let text = |name: &str| current.get(name).and_then(Value::as_str);
            let warned = role == "windows_reader"
                && text("decision") == Some("allow")
                && text("policy_action") == Some("warn");
            let allowed = active(&current) && (permitted(&current) || warned);
            Ok(if allowed { "allow" } else { "reject" })
        }
        _ => Err(invalid()),
    }
}

/// Classify a projected live receipt before resolving any contained directory.
pub fn route(receipt: &Map<String, Value>) -> &'static str {
    if workspace_receipt(receipt) {
        "workspace"
    } else if contained_receipt(receipt) {
        "contained"
    } else if active(receipt)
        && receipt.get("decision").and_then(Value::as_str) == Some("allow")
        && receipt
            .get("policy_action")
            .is_none_or(|action| action == "allow")
    {
        // A plain allow can retain a wrapper's issued containment. It
        // cannot itself authorize a contained launch.
        "plain"
    } else {
        "other"
    }
}

pub(crate) fn expectation(input: &Value) -> Result<Value, RestrictedPytestError> {
    let fields = input.as_object().ok_or_else(invalid)?;
    if let Some(request) = fields.get("evidence") {
        if fields
            .keys()
            .any(|key| !matches!(key.as_str(), "evidence" | "search_path"))
        {
            return Err(invalid());
        }
        return Ok(json!({"evidence": evidence(request)?}));
    }
    if let Some(receipt) = fields.get("route") {
        if fields
            .keys()
            .any(|key| !matches!(key.as_str(), "route" | "search_path"))
        {
            return Err(invalid());
        }
        return Ok(json!({"route": route(receipt.as_object().ok_or_else(invalid)?)}));
    }
    if fields.keys().any(|key| !FIELDS.contains(&key.as_str())) {
        return Err(invalid());
    }
    let kind = fields
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    let plan_profile = match fields.get("plan_profile") {
        None | Some(Value::Null) => None,
        Some(Value::String(profile)) => Some(profile.as_str()),
        Some(_) => return Err(invalid()),
    };
    let words = match fields.get("command") {
        Some(Value::Array(words)) if !words.is_empty() => words,
        _ => return Err(invalid()),
    };
    let words = words
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(invalid)?;
    let program = program_name(words[0]);
    let reason = reason(kind, plan_profile, program).ok_or_else(invalid)?;
    let profile = crate::hook_responses::contained_execution_profile(reason).ok_or_else(invalid)?;
    let Some(check) = fields.get("check") else {
        if fields.contains_key("step") {
            return Err(invalid());
        }
        return Ok(json!({"reason": reason, "profile": profile}));
    };
    let check = check.as_object().ok_or_else(invalid)?;
    if check.len() != 2 {
        return Err(invalid());
    }
    let receipt = check
        .get("receipt")
        .and_then(Value::as_object)
        .ok_or_else(invalid)?;
    let role = check
        .get("role")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    let outcome = receipt_outcome(reason, role, receipt)?;
    let Some(step) = fields.get("step") else {
        return Ok(json!({"outcome": outcome}));
    };
    receipt_step(step, role, outcome)
}

/// Bind a projected receipt to a prepared runner without sending argv to
/// the worker. Only the inline planner needs a program-specific reason.
pub fn worker_receipt_step(
    plan: &Value,
    role: &str,
    mode: &str,
    issued: bool,
) -> Result<Value, RestrictedPytestError> {
    let kind = plan["kind"].as_str().ok_or_else(invalid)?;
    let profile = match &plan["profile"] {
        Value::Null => None,
        Value::String(name) => Some(name.as_str()),
        _ => return Err(invalid()),
    };
    let expected = if kind == "inline_eval" {
        let selected = plan["inline_reason"].as_str().ok_or_else(invalid)?;
        ["bun", "node"]
            .into_iter()
            .filter_map(|program| reason(kind, profile, program))
            .find(|value| *value == selected)
    } else {
        reason(kind, profile, "")
    }
    .ok_or_else(invalid)?;
    crate::hook_responses::contained_execution_profile(expected).ok_or_else(invalid)?;
    let receipt = plan["receipt"].as_object().ok_or_else(invalid)?;
    let outcome = receipt_outcome(expected, role, receipt)?;
    receipt_step(&json!({"mode":mode, "issued":issued}), role, outcome)
}

fn receipt_outcome(
    reason: &str,
    role: &str,
    receipt: &Map<String, Value>,
) -> Result<&'static str, RestrictedPytestError> {
    let decision = receipt.get("decision").and_then(Value::as_str);
    let action = receipt.get("policy_action").and_then(Value::as_str);
    let matches_route = |reason: &str| {
        decision == Some("deny")
            && action == Some("sandbox-required")
            && receipt.get("reason_code").and_then(Value::as_str) == Some(reason)
            && crate::hook_responses::contained_execution_profile(reason).is_some_and(|expected| {
                receipt
                    .get("required_execution_profile")
                    .and_then(Value::as_str)
                    == Some(expected)
            })
    };
    let matched = match role {
        "planned" => matches_route(reason),
        "package" => matches_route("native_package_test_readonly_containment_required"),
        "capability" => {
            let transform = transforms_sources(reason);
            permitted(receipt)
                || (transform && matches_route("native_vitest_readonly_containment_required"))
        }
        _ => return Err(invalid()),
    };
    // A pending approval can appear as a block on a harness without a
    // prompt. Only a fresh, matching receipt can settle a wrapped retry.
    let outcome = if !active(receipt) {
        "reject"
    } else if matched {
        "accept"
    } else if role != "capability"
        && (matches!(action, Some("review" | "sandbox-required"))
            || (action == Some("block")
                && receipt.get("approval_resume").is_some_and(Value::is_object)))
    {
        "retry_wrapped"
    } else {
        "reject"
    };
    Ok(outcome)
}

fn receipt_step(step: &Value, role: &str, outcome: &str) -> Result<Value, RestrictedPytestError> {
    let step = step
        .as_object()
        .filter(|map| map.len() == 2)
        .ok_or_else(invalid)?;
    let mode = step
        .get("mode")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    let issued = step
        .get("issued")
        .and_then(Value::as_bool)
        .ok_or_else(invalid)?;
    let transitions = receipt_transitions();
    let routes = if issued {
        &transitions["issued"]
    } else {
        &transitions
    };
    let edges = routes
        .get(mode)
        .and_then(Value::as_object)
        .ok_or_else(invalid)?;
    if mode == "issued"
        || (role == "capability" && mode != "live")
        || (role == "package" && !matches!(mode, "initial" | "live"))
    {
        return Err(invalid());
    }
    let action = edges
        .get(outcome)
        .and_then(Value::as_str)
        .unwrap_or("reject");
    Ok(json!({"action": action}))
}

/// Dispatch a checked receipt using the plan's mode. An absent edge refuses
/// the run. Both callbacks end in "live", so a retry cannot authorize another
/// retry. A nested tool must satisfy its parent even on a local match.
pub fn receipt_transitions() -> Value {
    json!({
        "initial": {"accept": "finish", "retry_wrapped": "original"},
        "live": {"accept": "finish"},
        "carry": {"accept": "finish"},
        "anchor": {"accept": "finish", "retry_wrapped": "anchor"},
        "anchor_required": {"accept": "anchor", "retry_wrapped": "anchor"},
        // Removing settings adds a parent check without granting a retry
        // for a pending local decision, even if the original wrapper matched.
        "issued": {
            "initial": {"accept": "finish"},
            "live": {"accept": "finish"},
            "carry": {"accept": "finish"},
            "anchor": {"accept": "finish"},
            "anchor_required": {"accept": "anchor"}
        }
    })
}

/// Whether a fresh answer lets a helper question such as `node --help` run in
/// its box, or a Git step run on the host: an outright allow, or the silent
/// warning a `warn` default puts over an action the evaluator proved safe.
/// Guard ships with that default, so on a new install every proven-safe action
/// answers with it. Claude Code and Codex state an allow only as the hook's
/// permission decision, which counts when no other verdict is given. Watch
/// gives that warning only over the same proved allow; a call it would have
/// stopped keeps the reason of the stop, or `native_policy_observed_floor`.
fn permitted(receipt: &Map<String, Value>) -> bool {
    let text = |name: &str| receipt.get(name).and_then(Value::as_str);
    let verdict = match receipt.get("decision") {
        Some(decision) => decision.as_str(),
        None => text("permission_decision"),
    };
    verdict == Some("allow")
        && match text("policy_action") {
            Some("allow") => true,
            Some("warn") => text("reason_code") == Some("native_policy_warning"),
            _ => false,
        }
}

fn transforms_sources(reason: &str) -> bool {
    matches!(
        reason,
        "native_vitest_readonly_containment_required"
            | "native_node_build_output_containment_required"
    )
}

/// Recheck the executable behind a runner before entering its sandbox.
/// Only inline evaluation can carry the issued receipt through a plain reply.
/// A wrapped tool may retry from the session directory with anchored operands.
/// Git and pytest already checked the exact command in the first receipt.
pub fn runner_rechecks() -> Value {
    json!({
        "inline_eval": {"argv": "route", "scope": "caller", "receipt": "carry"},
        "node_tool": {"argv": "planned", "scope": "caller", "receipt": "anchor"},
        "node_test": {"argv": "route", "scope": "caller", "receipt": "live"},
        "vitest": {"argv": "planned", "scope": "capabilities", "receipt": "live"},
        "git": null,
        "pytest": null
    })
}

/// A transform must also satisfy the policy in the planner's resolved directory.
/// Always retain the original workspace even when the command selects a subdirectory.
pub fn capability_contexts() -> Value {
    let mut contexts = json!({});
    for (kind, profile) in [
        ("inline_eval", Some("node-eval-readonly-v1")),
        ("inline_eval", Some("python-eval-readonly-v1")),
        ("node_tool", Some("node-build-output-v1")),
        ("node_tool", Some("node-tool-readonly-v1")),
        ("vitest", None),
        ("node_test", None),
    ] {
        let mut directories = vec!["workspace", "cwd"];
        if reason(kind, profile, "node").is_some_and(transforms_sources) {
            directories.push("plan");
        }
        contexts[kind][profile.unwrap_or_default()] = json!(directories);
    }
    contexts
}

fn reason(kind: &str, plan_profile: Option<&str>, program: &str) -> Option<&'static str> {
    Some(match (kind, plan_profile) {
        ("inline_eval", Some("node-eval-readonly-v1")) if program == "bun" => {
            "native_bun_eval_readonly_containment_required"
        }
        ("inline_eval", Some("node-eval-readonly-v1")) => {
            "native_node_eval_readonly_containment_required"
        }
        ("inline_eval", Some("python-eval-readonly-v1")) => {
            "native_python_eval_readonly_containment_required"
        }
        ("node_tool", Some("node-build-output-v1")) => {
            "native_node_build_output_containment_required"
        }
        ("node_tool", Some("node-tool-readonly-v1")) => {
            "native_node_tool_readonly_containment_required"
        }
        ("git", None) => "native_git_readonly_containment_required",
        ("vitest", None) => "native_vitest_readonly_containment_required",
        ("node_test", None) => "native_node_test_readonly_containment_required",
        ("pytest", None) => "native_pytest_readonly_containment_required",
        _ => return None,
    })
}

#[cfg(test)]
#[path = "contained_expectation_tests.rs"]
mod tests;
