//! The daemon's fixed hook replies: the fail-safe envelope each harness
//! reads, and the reasons a refusal carries.

use std::path::Path;

use serde_json::{json, Map, Value};

use super::hook_scheduler;
#[cfg(test)]
pub(super) use crate::hook_fail_closed_envelopes::fill;
pub(super) use crate::hook_fail_closed_envelopes::{envelope, event_kind, ENVELOPES};

/// The reason and code a library step's `fail_safe` carries.
pub(super) fn refusal(refused: &Value) -> Option<(&str, &str)> {
    Some((
        refused.get("reason")?.as_str()?,
        refused.get("reason_code")?.as_str()?,
    ))
}

/// The reason a refusal that reached no verdict carries while the daemon is
/// still starting. Each update restarts the daemon, and until its worker host
/// has migrated the installed authority and published policy, hooks cannot
/// be reviewed. The refusal stays a deny; this only says why and when to
/// retry, instead of pointing at a repair a few seconds of waiting fixes.
pub(super) use crate::codex_hook_response::STARTING_REASON;

/// Refusals a daemon start can cause and a short wait clears: policy not yet
/// published, the hook worker or authority still coming up, and a hook that
/// ran out of time or room while they did. Other refusals that reach no
/// verdict, such as a Guard home mismatch or a command extension that failed
/// to evaluate, are not cured by waiting and keep their own reasons.
pub(super) const STARTUP_TRANSIENT_CODES: [&str; 7] = [
    "native_policy_not_ready",
    "native_policy_update_in_progress",
    "native_hook_worker_unavailable",
    "native_hook_worker_unavailable_before_compatibility",
    "native_approval_authority_busy",
    hook_scheduler::QUEUE_CAPACITY,
    hook_scheduler::DEADLINE_EXHAUSTED,
];

/// `reason`, or `STARTING_REASON` when the daemon is starting and `code` is a
/// refusal the start itself causes. Verdicts and lasting faults keep their
/// own reasons.
pub(super) fn startup_reason<'a>(starting: bool, reason: &'a str, code: &str) -> &'a str {
    if starting && STARTUP_TRANSIENT_CODES.contains(&code) {
        STARTING_REASON
    } else {
        reason
    }
}

pub(super) fn prepare_refusal(
    harness: &str,
    event: &str,
    refused: &Value,
    payload: &Map<String, Value>,
    starting: bool,
) -> Option<Value> {
    let (fallback, code) = refusal(refused)?;
    if let Some(allowed) = claude_recovery(harness, event, code, payload) {
        return Some(allowed);
    }
    let reason = refused
        .get("policy_failure")
        .and_then(Value::as_object)
        .filter(|_| code == "native_policy_not_ready")
        .map(crate::hook_policy_admission_op::daemon_reason);
    Some(fail_safe(
        harness,
        event,
        startup_reason(starting, reason.as_deref().unwrap_or(fallback), code),
        code,
    ))
}

/// The answer that lets a Claude Code recovery command run when the daemon
/// could not reach a verdict. Codex gets the same list in its hook bridge
/// (`codex_hook_bridge_recovery`); without it a Claude Code session whose
/// daemon cannot publish policy is refused every tool call, including the
/// `hol-guard daemon repair` the refusal asks for, until a person runs it in
/// a terminal. Only a word-for-word recovery or diagnostic command qualifies;
/// a real verdict, any other command and any other harness keep the refusal.
fn claude_recovery(
    harness: &str,
    event: &str,
    code: &str,
    payload: &Map<String, Value>,
) -> Option<Value> {
    use crate::codex_hook_bridge::recovery;
    if harness != "claude-code" || event != "PreToolUse" || !recovery::is_no_verdict(code) {
        return None;
    }
    let data = serde_json::to_string(payload).ok()?;
    Some(match recovery::daemon_recovery(&data)? {
        Ok(()) => json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow",
                "permissionDecisionReason": "HOL Guard could not finish preparing its policy, so it did not review this call. It runs because it only reads or repairs Guard's own state; every other action stays blocked until Guard answers.",
            },
        }),
        Err(reason) => fail_safe(harness, event, &reason, code),
    })
}

/// Whether `prepare_refusal` has a recovery answer for this call. Such a call
/// keeps that answer even when the policy wait used up the hook's deadline.
pub(super) fn has_recovery_answer(
    harness: &str,
    event: &str,
    refused: &Value,
    payload: &Map<String, Value>,
) -> bool {
    refusal(refused)
        .is_some_and(|(_, code)| claude_recovery(harness, event, code, payload).is_some())
}

/// Whether a `native_policy_not_ready` refusal only means the policy wait
/// used up the hook's own deadline: too little time is left for another wait
/// and the publisher reports no error. Waits are whole milliseconds, so one
/// can end in the last fraction of a millisecond before the deadline. Under a
/// burst the barrier waits in the admitted slot, so a hook that queued behind
/// others can run out of time while the next ACK is a moment away. That is
/// deadline exhaustion, and naming it so keeps the "policy not ready" reason
/// for a publisher that actually failed. The verdict is the same deny either
/// way; the caller answers a recovery command first (`has_recovery_answer`).
pub(super) fn policy_wait_outlived_deadline(refused: &Value, remaining_seconds: f64) -> bool {
    let shortest_wait = crate::hook_workspace_convergence::MIN_PUBLICATION_WAIT;
    if remaining_seconds >= shortest_wait.as_secs_f64()
        || refusal(refused).map(|(_, code)| code) != Some("native_policy_not_ready")
    {
        return false;
    }
    refused
        .get("policy_failure")
        .and_then(|failure| failure.get("last_error"))
        .and_then(Value::as_str)
        .is_none_or(|code| code.trim().is_empty())
}

/// The message a capacity refusal carries. A retry usually succeeds once a
/// cold start or a burst has passed; one that keeps failing points at a
/// daemon that needs repair, so each message names the command for the user
/// to run: repair from an agent's own shell is itself held, and the agent
/// re-plans around it.
///
/// The command names the refusing daemon's Guard home whenever it is not
/// known to be `<home_dir>/.hol-guard`, quoted for the shell: a bare
/// `hol-guard repair` would repair the default install and leave this one
/// refusing. An unknown home directory cannot prove the home is the default,
/// so it names the home too.
pub(super) fn capacity_reason(code: &str, guard_home: &Path, home_dir: &str) -> String {
    let command = if !home_dir.is_empty() && Path::new(home_dir).join(".hol-guard") == guard_home {
        "hol-guard repair".to_owned()
    } else {
        format!(
            "hol-guard repair --guard-home {}",
            crate::mcp_proxy_shlex::quote(&guard_home.to_string_lossy())
        )
    };
    let cause = if code == hook_scheduler::DEADLINE_EXHAUSTED {
        "HOL Guard could not complete local review within the hook deadline."
    } else {
        "HOL Guard is safely queueing the maximum local review workload."
    };
    format!("{cause} Retry this action; if it keeps failing, ask the user to run `{command}`.")
}

/// The harness's answer when the hook worker could not review the hook:
/// `fail_closed_response` with `native_hook_worker_unavailable`. Tool,
/// permission and prompt events get a constant deny in the harness envelope;
/// other events a constant payload that carries no verdict.
pub(super) fn fail_safe(harness: &str, event: &str, reason: &str, code: &str) -> Value {
    let contract: Value = serde_json::from_str(ENVELOPES).unwrap_or(Value::Null);
    let kind = event_kind(&contract, event);
    let reason = if kind == "prompt" {
        contract["defaults"]["prompt_reason"]
            .as_str()
            .unwrap_or(reason)
    } else {
        reason
    };
    envelope(
        &kind,
        harness,
        &[
            ("$reason", reason),
            ("$reason_code", code),
            ("$event_name", event),
        ],
    )
}
