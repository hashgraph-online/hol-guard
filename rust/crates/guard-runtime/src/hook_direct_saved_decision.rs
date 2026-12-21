//! The daemon's saved exact-action decision for a reviewed `PreToolUse`.
//!
//! When the edge asks for a review, the daemon first applies a decision the
//! user saved for this exact action: an "always block" blocks it, and an
//! "always allow" from the approval gate allows a review it may override.
//! This ports the steps of `pause_native_pre_tool_for_approval`
//! (`hook_native_review_approval.py`) up to `native_saved_review_response`
//! (`hook_native_saved_approval.py`) for the stores where those steps read
//! only local decisions that the bound integrity key verifies:
//!
//! - `native_review_policy_binding` (`native_hook_review_binding.py`) on the
//!   edge's own receipt;
//! - `native_exact_action_op` with the process
//!   environment and extension-control digest the daemon published;
//! - the decision probe and the non-consuming `resolve_policy_decision_lookup`
//!   against the integrity state the daemon published, which must still be
//!   the stored one and protected, composed with the workspace's portable Git
//!   identity (`hook_direct_saved_portable.rs`);
//! - the block or accepted-allow response.
//!
//! Remote decisions need no more evidence than the daemon ships: the lookup
//! never serves a cloud-sync or team-policy row and verifies no remote row's
//! integrity, so the integrity key and state go only with a local decision.
//! A custom extension rule (`native_local_cli_grant_response`) answers before
//! the saved decision, as it does in the daemon: its block wins outright, and
//! its allow lifts only a review the saved decision left standing and the
//! daemon may override.
//!
//! Any other shape defers, so the daemon takes the request: portable decisions
//! bound anywhere but the workspace's own identity, a portable identity the
//! resident does not resolve exactly, a cached policy bundle the resident
//! cannot judge the way the daemon would while a policy-bundle row is saved,
//! an integrity state other than the published protected one, a missing or
//! unreadable decision, and every step the daemon could answer differently.

use super::local_cli::block::ReviewVerdict;
use super::{reviewed_edge, HookDirectDefer, PRE_TOOL_USE};
use crate::connector_setup::grant_lifts;
use crate::local_store_read::{open_read_only, STORE_FILE_NAME};
use crate::policy_store::policy_store_direct_lane::DirectLaneBinding;
use crate::policy_store::PolicySnapshotStore;
use guard_command::hook_responses::Object;
use guard_contracts::{HOOK_RENDER_MAX_BYTES, NATIVE_EXACT_ACTION_MAX_BYTES};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

const REVIEW_ACTIONS: [&str; 2] = ["review", "require-reapproval"];
/// `GUARD_CONTROL_ACTION_TYPES` and `package`: never lifted by a broad grant.
const NON_OVERRIDABLE_ACTION_TYPES: [&str; 5] = [
    "guard_control",
    "guard-control",
    "guard_control_operation",
    "guard-control-operation",
    "package",
];
const SAVED_BLOCK_REASON_CODE: &str = "saved_exact_action_block";
const SAVED_BLOCK_REASON: &str = "You chose to always block this exact action in HOL Guard.";
/// The worst-case growth of a request on the daemon's wire, where every byte
/// may become a six-byte escape, plus room for the envelope.
const ESCAPE_FACTOR: usize = 6;
const ENVELOPE_BYTES: usize = 1_024;

/// The request facts the daemon reads a saved decision with.
pub(super) struct Context<'a> {
    pub(super) harness: &'a str,
    pub(super) payload: &'a Map<String, Value>,
    /// The payload as the daemon records it: no `hook_env`, and the
    /// execution environment present even when the caller sent none.
    pub(super) recorded_payload: &'a Map<String, Value>,
    pub(super) workspace: &'a str,
    pub(super) home_dir: &'a str,
    pub(super) guard_home: &'a str,
    pub(super) binding: &'a DirectLaneBinding,
    /// What a queued review's allow hint is resolved against. Without it a
    /// review that could carry one stays with the daemon.
    pub(super) hint: Option<&'a HintScope<'a>>,
}

/// The admitted store and the hook's deadline, for the allow hint a queued
/// review is stored with.
pub(super) struct HintScope<'a> {
    pub(super) policy_store: &'a PolicySnapshotStore,
    pub(super) deadline: Instant,
}

/// The edge result with the daemon's response, for a review the daemon
/// answers from a saved exact-action decision or an approve-once retry.
pub(super) fn answer(edge: &[u8], context: &Context<'_>) -> Result<Value, HookDirectDefer> {
    let mut parsed = reviewed_edge(edge, PRE_TOOL_USE)?;
    let result = parsed
        .get("result")
        .and_then(Value::as_object)
        .ok_or(HookDirectDefer::SavedDecision)?
        .clone();
    if !result
        .get("minimum_action")
        .and_then(Value::as_str)
        .is_some_and(|action| REVIEW_ACTIONS.contains(&action))
    {
        return Err(HookDirectDefer::NotAllow);
    }
    // A daemon that published no saved-decision state keeps every review.
    let binding = context.binding;
    let (Some(environment), Some(control_digest)) = (
        binding.exact_action_environment.as_ref(),
        binding.exact_action_control_digest.as_ref(),
    ) else {
        return Err(HookDirectDefer::NotAllow);
    };
    let input = query::QueryInput {
        harness: context.harness,
        payload: context.payload,
        workspace: context.workspace,
        home_dir: context.home_dir,
        environment: &environment.0,
        control_digest,
    };
    let receipt = parsed.get("receipt");
    let (artifact_id, exact) = query::exact_action(&input, &result, receipt)?;
    let encoded = serde_json::to_vec(&exact).map_err(|_| HookDirectDefer::SavedDecision)?;
    if encoded.len() * ESCAPE_FACTOR + ENVELOPE_BYTES > NATIVE_EXACT_ACTION_MAX_BYTES {
        return Err(HookDirectDefer::SavedDecision);
    }
    let token = crate::native_exact_action_op::approval_token_for_home(
        &exact,
        Path::new(context.guard_home),
    );

    // The driver is recorded before the read snapshot opens (BP-T065).
    let site_selectors = site_grant::selectors(context, &result);
    let custom;
    let store_path = Path::new(context.guard_home).join(STORE_FILE_NAME);
    {
        let connection = open_read_only(&store_path)
            .ok()
            .flatten()
            .ok_or(HookDirectDefer::SavedDecision)?;
        // One read snapshot for the shape checks and the lookup they gate, so
        // a decision or state the daemon commits between them cannot slip
        // past. It ends with this block, before the approve-once spend.
        let _snapshot = connection
            .unchecked_transaction()
            .map_err(|_| HookDirectDefer::SavedDecision)?;
        let store = StoreShape {
            connection: &connection,
            harness: context.harness,
            artifact_id: &artifact_id,
        };
        if !store.supported()? {
            return Err(HookDirectDefer::SavedDecision);
        }
        // A custom grant answers before any saved decision or approval, but
        // the daemon reads one only while the store holds a grant row.
        custom = store
            .grants()?
            .then(|| custom_grant(context, &result, &environment.0))
            .flatten();
        if let Some(ReviewVerdict::Blocked(name)) = &custom {
            // A custom block wins over any saved decision or approval.
            parsed["harness_response"] =
                super::local_cli::block::block_response(context.harness, &result, name, false)
                    .ok_or(HookDirectDefer::SavedDecision)?;
            return Ok(parsed);
        }
        match &token {
            Ok(token) if store.decided(Some(token))? => {
                let saved = saved_response(context, &store, &result, token)?;
                if let Some(response) = saved {
                    admit_if_accepted(context, &response);
                    hand_approval_to_relay(context, &response);
                    parsed["harness_response"] = response;
                    return Ok(parsed);
                }
            }
            Ok(_) => {}
            // A token the daemon may still derive could read a decision this
            // artifact holds, so only an undecided artifact skips the read.
            Err(_) if store.decided(None)? => return Err(HookDirectDefer::SavedDecision),
            Err(_) => {}
        }
        // A site grant answers the review a saved exact decision left standing.
        if let Some(response) = site_grant::answer(context, &connection, &result, &site_selectors)?
        {
            admit_if_accepted(context, &response);
            parsed["harness_response"] = response;
            return Ok(parsed);
        }
    }
    // The custom allow lifts only an overridable review due to non-recognition,
    // so it never weakens a block, a floor or a risk signal on the operands.
    let reason = result.get("reason_code").and_then(Value::as_str);
    if custom == Some(ReviewVerdict::Allowed) && overridable(&result) && grant_lifts(reason) {
        let mut allowed = result.clone();
        for key in ["decision", "minimum_action", "policy_action"] {
            allowed.insert(key.to_owned(), json!("allow"));
        }
        let response =
            render(context.harness, &allowed, "accepted").ok_or(HookDirectDefer::SavedDecision)?;
        admit_if_accepted(context, &response);
        parsed["harness_response"] = response;
        return Ok(parsed);
    }
    let (response, notice) = match consume::answer(context, &result, &exact, receipt, &artifact_id)?
    {
        Some(response) => {
            admit_if_accepted(context, &response);
            hand_approval_to_relay(context, &response);
            (response, None)
        }
        None => {
            // Past the ask cap the session is paused, and no card is filed (BPN-T069).
            let call = live::call(context);
            if let Some(paused) = live::over_cap(context, &result, call.as_ref())? {
                parsed["harness_response"] = paused;
                return Ok(parsed);
            }
            let queued = review_queue::answer(context, &result, receipt, &exact, &token)?;
            // The review is shown, so its provider caution counts against the session (BP-T127).
            use crate::mcp_tool_policy_provider::hook;
            hook::count_shown(
                hook::session_id_of(context.harness, context.payload).as_deref(),
                hook::call_id_of(context.payload).as_deref(),
                result.get("reason_code").and_then(Value::as_str),
            );
            if let Some(call) = call {
                call.asked();
            }
            queued
        }
    };
    parsed["harness_response"] = response;
    // The desktop setup notice for a connector-setup review is raised by the
    // evidence drain once the hook is answered.
    if let Some(notice) = notice {
        parsed[crate::hook_direct::CONNECTOR_NOTICE_FIELD] = notice;
    }
    Ok(parsed)
}

/// `native_local_cli_grant_response` for this review: the custom rule the
/// daemon reads before any saved decision, or `None` when none applies. The
/// daemon reads it only for a review it holds at a review action, and
/// resolves the launch against `Path.home()` and `os.environ`, which it
/// published as `environment`.
fn custom_grant(
    context: &Context<'_>,
    result: &Object,
    environment: &BTreeMap<String, String>,
) -> Option<ReviewVerdict> {
    if !result
        .get("policy_action")
        .and_then(Value::as_str)
        .is_some_and(|action| REVIEW_ACTIONS.contains(&action))
    {
        return None;
    }
    let user_home = review_request::expanded_home(environment);
    super::local_cli::review_grant(&super::local_cli::RuleCheck {
        // The recorded payload keeps the execution environment the hook
        // stamped, whose `PATH` the launch resolves with.
        payload: Some(context.recorded_payload),
        harness: context.harness,
        workspace: context.workspace,
        home_dir: context.home_dir,
        guard_home: context.guard_home,
        // The daemon pauses no review in Watch, so this lane never records.
        recording_only: false,
        launch_env: user_home
            .as_deref()
            .map(|user_home| super::local_cli::LaunchEnv {
                user_home,
                env: environment,
            }),
    })
}

/// `native_saved_decision_response` for a token with an exact decision: the
/// rendered verdict, or `None` when the decision leaves the review standing.
fn saved_response(
    context: &Context<'_>,
    store: &StoreShape<'_>,
    result: &Object,
    token: &str,
) -> Result<Option<Value>, HookDirectDefer> {
    let lookup = lookup::policy_lookup(context, store.connection, store.artifact_id, Some(token))?;
    match saved_verdict(result, &lookup, store.artifact_id, token) {
        Some((verdict, status)) => render(context.harness, &verdict, status)
            .map(Some)
            .ok_or(HookDirectDefer::SavedDecision),
        None => Ok(None),
    }
}

pub(super) fn exact_command_block_response(
    context: &Context<'_>,
    result: &Object,
) -> Result<Option<Value>, HookDirectDefer> {
    exact_command::exact_command_block_response(context, result)
}

/// `native_saved_decision_response` after its lookup: the verdict to render
/// and its reuse status for a qualifying decision, `None` for every other
/// outcome.
pub(crate) fn saved_verdict(
    result: &Object,
    lookup: &Value,
    artifact_id: &str,
    token: &str,
) -> Option<(Object, &'static str)> {
    if !lookup.is_object() || truthy(lookup.get("ignored_local_integrity")) {
        return None;
    }
    let decision = lookup.get("decision")?.as_object()?;
    if decision.get("scope").and_then(Value::as_str) != Some("artifact")
        || decision.get("artifact_id").and_then(Value::as_str) != Some(artifact_id)
        || decision.get("artifact_hash").and_then(Value::as_str) != Some(token)
    {
        return None;
    }
    match decision.get("action").and_then(Value::as_str) {
        Some("block") => {
            let blocked = blocked_verdict(result, SAVED_BLOCK_REASON_CODE, SAVED_BLOCK_REASON);
            Some((blocked, "blocked"))
        }
        Some("allow")
            if decision.get("source").and_then(Value::as_str) == Some("approval-gate")
                && !truthy(decision.get("expires_at"))
                && approvable(result) =>
        {
            let mut allowed = result.clone();
            for key in ["decision", "minimum_action", "policy_action"] {
                allowed.insert(key.to_owned(), json!("allow"));
            }
            Some((allowed, "accepted"))
        }
        _ => None,
    }
}

/// `result` as a block with its own reason.
fn blocked_verdict(result: &Object, reason_code: &str, reason: &str) -> Object {
    let mut blocked = result.clone();
    for (key, value) in [
        ("decision", "deny"),
        ("minimum_action", "block"),
        ("policy_action", "block"),
        ("reason_code", reason_code),
        ("reason", reason),
    ] {
        blocked.insert(key.to_owned(), json!(value));
    }
    blocked
}

/// The rendered verdict marked with its reuse status, or `None` when the
/// daemon's render request could exceed its size limit.
/// Records the approval witness for a call this hook lets through on the
/// user's answer, so its `PostToolUse` honors the same approval
/// (`native_admitted_call`).
/// An answer that rests on an Allow once records it only once that approval
/// is spent ([`consume::after_spend`]).
fn admit_if_accepted(context: &Context<'_>, response: &Value) {
    if crate::native_admitted_call::accepted(response.get("approval_reuse_status")) {
        let (guard_home, harness) = (context.guard_home.to_owned(), context.harness.to_owned());
        let payload = context.payload.clone();
        let live = live::call(context);
        consume::after_spend(move || {
            if let Some(call) = live {
                call.acted_soon();
            }
            crate::native_admitted_call::record_for_hook(&guard_home, &harness, &payload);
        });
    }
}

/// Hands a browser call the user's approval allowed to Guard's relay for the same call, when the
/// harness runs the server inside it (`relay_approved_call.rs`). Like the admission, a handoff
/// resting on an Allow once waits for its spend, so a call the daemon answered first is never
/// left claimable for the relay a second time.
fn hand_approval_to_relay(context: &Context<'_>, response: &Value) {
    if !crate::native_admitted_call::accepted(response.get("approval_reuse_status")) {
        return;
    }
    let launch = review_request::browser::HookLaunch {
        workspace: Some(context.workspace),
        home_dir: Some(context.home_dir),
    };
    if let Some(approved) = site_grant::relay::approved_call(
        context.harness,
        context.payload,
        context.guard_home,
        launch,
    ) {
        consume::after_spend(move || approved.record());
    }
}

pub(crate) fn render(harness: &str, verdict: &Object, status: &str) -> Option<Value> {
    let encoded = serde_json::to_vec(verdict).ok()?.len() + harness.len();
    if encoded * ESCAPE_FACTOR + ENVELOPE_BYTES > HOOK_RENDER_MAX_BYTES {
        return None;
    }
    Some(render_approval(harness, verdict, status))
}

/// Render a verdict already held by the resident, without budgeting for an
/// extra serialized request to the daemon.
pub(crate) fn render_approval(harness: &str, verdict: &Object, status: &str) -> Value {
    crate::hook_review_pause_op::render_response(harness, verdict, status)
}

/// `_native_review_is_approvable`: a review the user answers. The user's own
/// exact-action allow holds for every such review, whatever its action type
/// (`docs/guard/approval-invariant.md`).
fn approvable(result: &Object) -> bool {
    let review = |key: &str| {
        result
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(|action| REVIEW_ACTIONS.contains(&action))
    };
    review("policy_action") && review("minimum_action")
}

/// `_native_review_is_overridable`: a review a broad local-CLI grant may lift.
pub(crate) fn overridable(result: &Object) -> bool {
    let action_type = result
        .get("action")
        .and_then(Value::as_object)
        .and_then(|action| action.get("action_type"));
    approvable(result) && overridable_action_type(action_type)
}

/// Whether a review of this `action.action_type` may be lifted by a broad
/// grant: never Guard control or a package action. An unhashable action type,
/// which raises in Python, is never overridable here.
pub(crate) fn overridable_action_type(action_type: Option<&Value>) -> bool {
    match action_type {
        Some(Value::String(kind)) => !NON_OVERRIDABLE_ACTION_TYPES.contains(&kind.as_str()),
        Some(Value::Array(_) | Value::Object(_)) => false,
        _ => true,
    }
}

/// Python truthiness of an optional JSON value.
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|value| value != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(fields)) => !fields.is_empty(),
    }
}

use store::StoreShape;
#[path = "hook_direct_saved_query.rs"]
mod query;

#[path = "hook_direct_saved_consume.rs"]
pub(crate) mod consume;

#[path = "hook_direct_saved_live.rs"]
mod live;

#[path = "hook_direct_saved_portable.rs"]
mod portable;

#[path = "hook_direct_saved_store.rs"]
mod store;

#[path = "hook_direct_saved_lookup.rs"]
mod lookup;

#[cfg(unix)]
#[path = "hook_direct_root_grant.rs"]
pub(crate) mod root_grant;
#[path = "hook_direct_site_grant.rs"]
pub(crate) mod site_grant;

#[path = "hook_direct_saved_exact_command.rs"]
mod exact_command;

// Read once the direct lane queues a reviewed `PreToolUse` itself.
#[path = "hook_direct_review_request.rs"]
pub(crate) mod review_request;

#[path = "hook_direct_review_queue.rs"]
pub(crate) mod review_queue;

#[path = "hook_direct_review_hint.rs"]
pub(crate) mod review_hint;

#[cfg(test)]
#[path = "hook_direct_saved_decision_tests.rs"]
pub(crate) mod tests;
