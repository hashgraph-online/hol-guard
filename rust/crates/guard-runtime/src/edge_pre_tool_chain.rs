//! The pre-tool verdict chain, shared by the hook and by the steps of a
//! chained command judged one at a time.

use crate::browser_live::hook::{only_recorded, refused, Observation};
use crate::policy_enforcement::AdmittedPolicySnapshot;
use crate::{git_rules, runtime_known_vulnerable as runtime_risk};
use guard_contracts::{GuardHookEnvelopeV2, PreToolResultV1};
use serde_json::{Map, Value};
use std::time::{Duration, Instant};

/// The most of a hook's budget the native check leaves for its caller.
const REVIEW_QUEUE_RESERVE_MS: u64 = 500;

/// When the native check must stop. A check that runs out of time settles at
/// a review, and that review keeps Allow once and Always allow only if the
/// caller still has time to queue its approval card and render the pause.
/// A check given the whole budget leaves none, so the caller can only fail
/// closed with a block no approval can clear. The check therefore stops a
/// quarter of the budget early, never more than half a second.
pub(super) fn native_check_deadline(budget_ms: Option<u64>) -> Instant {
    Instant::now() + Duration::from_millis(native_check_budget_ms(budget_ms))
}

/// The part of the hook's budget the native check may spend.
pub(super) fn native_check_budget_ms(budget_ms: Option<u64>) -> u64 {
    let budget = budget_ms.unwrap_or(9_000).min(9_000);
    budget - (budget / 4).min(REVIEW_QUEUE_RESERVE_MS)
}

/// The `PreToolUse` and `UserPromptSubmit` verdict before the per-session
/// stop: the native review, then every policy layer joined over it. It holds
/// no session state, so it also judges one step of a chained command alone
/// (`edge_local_cli_compound.rs`).
fn judge_pre_tool_with_observation(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    event_name: &str,
    policy_snapshot: Option<&AdmittedPolicySnapshot>,
) -> Result<(PreToolResultV1, Option<Observation>), String> {
    // Every layer reads Guard's own approval center against the envelope's Guard home, not the
    // home the runtime process started with.
    let _guard_home = guard_command::browser_guard_origin::scope_call_guard_home(Some(
        envelope.source.guard_home.as_str(),
    ));
    let unavailable_environment = guard_contracts::GuardExecutionEnvironmentV1::unavailable();
    crate::edge_git_push::install();
    let native_review = |payload: &Value| {
        guard_command::pretool::evaluate_pre_tool_envelope_with_execution_context(
            harness,
            event_name,
            payload,
            policy_snapshot.and_then(|snapshot| snapshot.command_extensions.as_ref()),
            Some(native_check_deadline(envelope.deadline_budget_ms)),
            // The envelope carries only the roots. Every proof a context
            // holds is set by a caller with the command, so all stay false.
            guard_command::pretool::PathContext {
                home_dir: Some(envelope.source.home_dir.as_str()),
                guard_home: Some(envelope.source.guard_home.as_str()),
                cwd: envelope.source.cwd.as_deref(),
                ..Default::default()
            },
            Some(
                envelope
                    .source
                    .execution_environment
                    .as_ref()
                    .unwrap_or(&unavailable_environment),
            ),
        )
    };
    let native = native_review(&envelope.raw_payload);
    let native = crate::omp_yield_input_scan::scan(
        &envelope.raw_payload,
        envelope.deadline_budget_ms,
        native,
    )?;
    let evaluated = if let Some(snapshot) = policy_snapshot {
        crate::policy_enforcement::apply_pre_tool_policy_for_hook(snapshot, envelope, native)?
    } else {
        native
    };
    let evaluated = crate::browser_cli_command::apply_to_envelope(
        envelope,
        harness,
        policy_snapshot,
        evaluated,
        native_review,
    )?;
    let evaluated =
        crate::native_exact_action_op::require_bash_owner(envelope, policy_snapshot, evaluated);
    let evaluated = crate::network_protection::apply_to_envelope(envelope, evaluated);
    let evaluated = crate::browser_debug_ports::apply_to_envelope(envelope, harness, evaluated);
    let evaluated =
        crate::mcp_tool_policy_provider::hook::apply_to_envelope(envelope, harness, evaluated);
    let evaluated = rule_reviews_then_runtime(
        envelope,
        policy_snapshot,
        evaluated,
        runtime_risk::apply_to_envelope,
    );
    let evaluated = crate::browser_team_hook::apply_to_envelope(envelope, harness, evaluated);
    let (evaluated, observation) =
        crate::browser_live::hook::evaluate_for_envelope(envelope, harness, evaluated);
    // Last, so that nothing after it clears a review for private text that is leaving.
    let evaluated =
        crate::browser_leak::hook::apply_to_envelope(envelope, harness, event_name, evaluated);
    let evaluated = crate::policy_enforcement::deferred_prompt_review(evaluated);
    Ok((evaluated, observation))
}

/// Judge a standalone step and record its strip observation, without granting CLI start authority.
fn judge_pre_tool(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    event_name: &str,
    policy_snapshot: Option<&AdmittedPolicySnapshot>,
) -> Result<PreToolResultV1, String> {
    let (verdict, observation) =
        judge_pre_tool_with_observation(envelope, harness, event_name, policy_snapshot)?;
    if let Some(observation) = observation {
        observation.enqueue();
    }
    Ok(verdict)
}

/// The pre-tool chain, with the Watch flag settled around it: a call of a stopped or paused browser
/// session is answered as in Protect. The chain reads the session's state again, so a stop given
/// while it ran is enforced too.
pub(crate) fn evaluate_pre_tool_chain(
    envelope: &mut GuardHookEnvelopeV2,
    harness: &str,
    event_name: &str,
    policy_snapshot: Option<&AdmittedPolicySnapshot>,
) -> Result<PreToolResultV1, String> {
    envelope.recording_only = only_recorded(envelope, harness, event_name);
    let (evaluated, observation) =
        judge_pre_tool_with_observation(envelope, harness, event_name, policy_snapshot)?;
    // Record the allowed CLI start before a best-effort strip writer for the
    // same call can take the SQLite write reservation.
    crate::browser_cli_command::note_verdict(envelope, harness, &evaluated);
    crate::browser_leak::hook::note_verdict(envelope, harness, event_name, &evaluated);
    if let Some(observation) = observation {
        observation.enqueue();
    }
    // Read again: a pause given while an earlier check blocked the call left no refusal of its own.
    envelope.recording_only = only_recorded(envelope, harness, event_name) && !refused(&evaluated);
    Ok(evaluated)
}

type Overlay =
    fn(&GuardHookEnvelopeV2, Option<&AdmittedPolicySnapshot>, PreToolResultV1) -> PreToolResultV1;

/// The saved exact-command and git rule reviews, then the known-vulnerable
/// runtime overlay. The rule reviews act only on a call nothing holds yet, and
/// the runtime overlay records a finding over a review that is already there
/// with a code a script grant cannot lift. In the other order the runtime
/// finding would hold the call first, the rule reviews would add nothing, and
/// a script grant that answers the finding would clear the rule's review too.
fn rule_reviews_then_runtime(
    envelope: &GuardHookEnvelopeV2,
    policy_snapshot: Option<&AdmittedPolicySnapshot>,
    evaluated: PreToolResultV1,
    runtime: Overlay,
) -> PreToolResultV1 {
    let evaluated = git_rules::after_exact_review(envelope, policy_snapshot, evaluated);
    let evaluated = crate::blood_package::apply(envelope, policy_snapshot, evaluated);
    runtime(envelope, policy_snapshot, evaluated)
}

/// One step of a chained command, judged as a command of its own: the hook's
/// envelope with the step's payload and the time left for it.
pub(super) fn step(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    event_name: &str,
    policy_snapshot: Option<&AdmittedPolicySnapshot>,
    payload: &Value,
    budget_ms: u64,
) -> Option<Map<String, Value>> {
    let mut alone = envelope.clone();
    alone.raw_payload = payload.clone();
    alone.deadline_budget_ms = Some(budget_ms);
    let verdict = judge_pre_tool(&alone, harness, event_name, policy_snapshot).ok()?;
    match serde_json::to_value(verdict).ok()? {
        Value::Object(verdict) => Some(verdict),
        _ => None,
    }
}

#[cfg(test)]
#[path = "edge_pre_tool_chain_tests.rs"]
mod tests;
