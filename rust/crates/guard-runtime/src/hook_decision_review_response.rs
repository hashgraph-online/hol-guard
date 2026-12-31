//! `HookDecide` `silent_review_block` and `paused_review` — the response a
//! native PreToolUse review shows the agent.
//!
//! A paused review is the prompted pause with the signed review link in its
//! reason. A silent review is the block the agent sees when the user is not
//! asked.
//!
//! The daemon queues the review (or fails to) and looks up the connector that
//! ran the call; this composes everything the agent reads from there:
//!
//! * the reason: the connector's setup text when the review was queued with
//!   one, else the safe-alternative text for the native reason and code;
//! * the read-only wait hint, when the identical retry reuses an approval;
//! * the review link, only when an approval can unblock the action and the
//!   user is asked, no setup text applies, or the connector is a local one;
//! * the rendered `safe-alternative` response, never prompted, with the
//!   `approval_resume` handle a bound retry can watch.
//!
//! The approval invariant is untouched: this renders a block the agent sees,
//! and the queued row keeps whatever choices its binding offers. A malformed
//! query is an error the transport fails closed on, never a default block.

use std::path::Path;

use guard_command::hook_responses::{pre_tool_review, Object};
use guard_contracts::{
    PausedReviewInputsV1, PausedReviewV1, SilentReviewBlockInputsV1, SilentReviewBlockV1,
};
use serde_json::{json, Value};

/// Transport and downgrade order for hosts with an earlier resident.
pub(crate) fn transport() -> Value {
    json!({
        "operation": {
            "operation": "hook_decide",
            "feature": guard_contracts::HOOK_DECISION_FEATURE,
            "prefix": "native_hook_decision",
            "request_schema": guard_contracts::HOOK_DECISION_REQUEST_SCHEMA,
            "result_schema": guard_contracts::HOOK_DECISION_RESULT_SCHEMA,
            "request_id_prefix": "hook-decision",
            "timeout_seconds": 5
        },
        "feature": guard_contracts::HOOK_DECISION_REVIEW_RESPONSE_FEATURE,
        "reply": {
            "kind": "string",
            "response": "object"
        },
        "approval": [
            "approval_url",
            "request_id",
            "approval_center_url"
        ],
        "kind": "paused_review",
        "attempts": [
            "review",
            "verdict",
            "standalone"
        ],
        "queue_attempts": [
            "resident",
            "standalone"
        ]
    })
}

use crate::blocked_request_mode::{
    approval_wait_hint_for_home, falsy_or_text, safe_alternative_block,
    safe_alternative_reason_with_retry, BLOCKED_REASON,
};
use crate::guard_store_json::py_strip;
use crate::native_review_link::{
    agent_review_reason, canonical_harness, now_micros, without_raw_url, SIGNED_LINK_UNAVAILABLE,
};

const INVALID: &str = "native_hook_decision_payload_invalid";
/// The reason a paused review shows when its verdict carries none.
pub(crate) const REVIEW_DEFAULT_REASON: &str =
    "HOL Guard requires review before this action can execute.";

/// Whether a queued silent block names its approval link: only when
/// approving the row can let the agent run the action, and not for a remote
/// connector's setup reason in the default mode. A Codex bridge holds its
/// wait exactly when the block names the link.
pub(crate) fn silent_review_links(
    approval_can_unblock: bool,
    ask: bool,
    has_setup_reason: bool,
    connector_is_local: bool,
) -> bool {
    approval_can_unblock && (ask || !has_setup_reason || connector_is_local)
}

pub(crate) fn silent_review_block(
    inputs: &SilentReviewBlockInputsV1,
) -> Result<SilentReviewBlockV1, String> {
    respond(inputs, |harness, reason, url| {
        signed_review_reason(&inputs.guard_home, harness, reason, url)
    })
}

pub(crate) fn paused_review(inputs: &PausedReviewInputsV1) -> PausedReviewV1 {
    pause(inputs, |harness, reason, url| {
        signed_review_reason(&inputs.guard_home, harness, reason, url)
    })
}

/// `agent_review_reason` for `guard_home` at the current clock: signed with
/// the daemon token unless a presence device is enrolled.
fn signed_review_reason(
    guard_home: &str,
    harness: &str,
    reason: &str,
    url: &str,
) -> Option<String> {
    let linked = agent_review_reason(harness, reason, url, Path::new(guard_home), now_micros()?)?;
    Some(crate::desktop_review_link::with_desktop_link(
        linked,
        Path::new(guard_home),
        url,
    ))
}

/// The paused review for `inputs`; `link` is `native_review_reason` with the
/// daemon token and clock already bound. A link shape the resident cannot sign
/// leaves no raw URL in the reason; the queued row is still in the inbox.
fn pause(
    inputs: &PausedReviewInputsV1,
    link: impl FnOnce(&str, &str, &str) -> Option<String>,
) -> PausedReviewV1 {
    let url = inputs
        .approval
        .as_ref()
        .and_then(|approval| approval.get("approval_url"))
        .and_then(Value::as_str)
        .map(py_strip)
        .filter(|url| !url.is_empty());
    let reason = match inputs.verdict.get("reason") {
        Some(Value::String(text)) if !text.is_empty() => text.as_str(),
        _ => REVIEW_DEFAULT_REASON,
    };
    let linked = url.and_then(|url| {
        link(&canonical_harness(&inputs.harness), reason, url).or_else(|| {
            // The resident could not reproduce or sign this link shape, so the
            // agent reads the reason without a raw URL it cannot act on.
            Some(
                py_strip(&format!(
                    "{} {SIGNED_LINK_UNAVAILABLE}",
                    without_raw_url(reason, url)
                ))
                .to_owned(),
            )
        })
    });
    PausedReviewV1 {
        response: pre_tool_review(
            &inputs.harness,
            &inputs.verdict,
            inputs.approval.as_ref(),
            linked.as_deref(),
        ),
    }
}

/// The response for `inputs`; `link` is `native_review_reason` with the
/// daemon token and clock already bound.
fn respond(
    inputs: &SilentReviewBlockInputsV1,
    link: impl FnOnce(&str, &str, &str) -> Option<String>,
) -> Result<SilentReviewBlockV1, String> {
    let result: &Object = &inputs.result;
    if crate::browser_leak::is_quiet_hold(result) {
        // The hold names the safe other way, so the agent goes on: no link, and nothing to wait for.
        let reason = falsy_or_text(result.get("reason"), BLOCKED_REASON).ok_or(INVALID)?;
        return Ok(SilentReviewBlockV1 {
            response: safe_alternative_block(&inputs.harness, result, reason),
        });
    }
    // A review that never reached the inbox has no setup row to point at.
    let setup = inputs.setup_reason.as_deref().filter(|_| inputs.queued);
    let mut reason = match setup.filter(|text| !text.is_empty()) {
        Some(text) => text.to_owned(),
        None => {
            let reason = falsy_or_text(result.get("reason"), BLOCKED_REASON).ok_or(INVALID)?;
            let code = falsy_or_text(result.get("reason_code"), "").ok_or(INVALID)?;
            safe_alternative_reason_with_retry(
                reason,
                Some(if code.is_empty() { "unknown" } else { code }),
                Some(inputs.queued),
                inputs.retry_reuses_approval,
                inputs.exact_action_allowable,
            )
        }
    };
    // Approving a row that is neither bound to the retry nor eligible for an
    // exact-action Always cannot let the agent run the action, so the reason
    // does not send the user to approve it; nor does a remote connector's
    // setup reason in the default mode.
    let links = silent_review_links(
        inputs.retry_reuses_approval || inputs.exact_action_allowable,
        inputs.ask,
        setup.is_some(),
        inputs.connector_is_local,
    );
    let request_id = inputs.request_id.as_deref().filter(|_| inputs.queued);
    use crate::blocked_request_mode::NextStep;
    let step =
        if inputs.retry_reuses_approval && request_id.is_some_and(|id| !id.is_empty()) && links {
            crate::blocked_request_mode::suggest_next_step(
                &canonical_harness(&inputs.harness),
                inputs.ask,
                setup.is_some(),
                result
                    .get("reason_code")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
                &inputs.guard_home,
                &inputs.home_dir,
                &mut reason,
            )
        } else {
            NextStep::Wait
        };
    let redirected = step != NextStep::Wait;
    if let Some(id) = request_id.filter(|_| inputs.retry_reuses_approval && !redirected) {
        let hint = approval_wait_hint_for_home(id, &inputs.guard_home, &inputs.home_dir);
        reason = py_strip(&format!("{reason} {hint}")).to_owned();
    }
    let url = inputs
        .approval_url
        .as_deref()
        .filter(|_| inputs.queued && links)
        .map(py_strip)
        .filter(|url| !url.is_empty());
    if let Some(url) = url {
        // A link shape the resident cannot sign leaves no raw URL behind, as
        // the direct lane does once a request is queued.
        reason = match link(&canonical_harness(&inputs.harness), &reason, url) {
            Some(linked) => crate::native_review_link::redirect_relay(linked, redirected),
            None => py_strip(&format!(
                "{} {SIGNED_LINK_UNAVAILABLE}",
                without_raw_url(&reason, url)
            ))
            .to_owned(),
        };
    }
    let mut response = safe_alternative_block(&inputs.harness, result, &reason);
    if let Some(id) = request_id.filter(|id| {
        inputs.retry_reuses_approval && !id.is_empty() && step != NextStep::Replacement
    }) {
        response.insert(
            "approval_resume".to_owned(),
            json!({"request_id": id, "poll_path": format!("/v1/requests/{id}")}),
        );
    }
    Ok(SilentReviewBlockV1 { response })
}

#[cfg(test)]
#[path = "hook_decision_review_response_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "hook_decision_review_held_tests.rs"]
mod held_tests;
