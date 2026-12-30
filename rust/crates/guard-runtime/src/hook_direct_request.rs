//! Wire handling for the direct hook request and its fallback to the worker.

use serde::Deserialize;
use serde_json::{json, Value};

use super::{answer, PolicySnapshotStore};

pub(crate) const HOOK_DIRECT_RESULT_SCHEMA: &str = "guard-hook-direct-result.v1";
const ANSWER: &str = "answer";
const DEFER: &str = "defer";

/// Optional fields are omitted entirely for earlier deny_unknown_fields
/// readers. A continuation is meaningful only with a negotiated route.
pub(crate) fn request_plan() -> Value {
    use super::{
        lifecycle::QUESTION_TOOL, CLAUDE_CODE, CURSOR, POST_TOOL_USE, PRE_TOOL_USE,
        USER_PROMPT_SUBMIT,
    };
    use crate::hook_worker_route::{CONTINUATION_FEATURE, FEATURE};
    json!({
        "feature": super::HOOK_DIRECT_FEATURE,
        "defer": DEFER,
        "answer": ANSWER,
        "fallback": {"local_cli_rules": true, "observe_local_cli": true, "containment_sink": true},
        // Reviewed answers carry the event and harness. Only these routes
        // and non-review lifecycle events may omit the receipt.
        "compact": {
            (PRE_TOOL_USE): { (CURSOR): super::cursor::compact_reply_route() },
            (POST_TOOL_USE): { (CLAUDE_CODE): ["tool_name", [QUESTION_TOOL], "compact", null] },
            (USER_PROMPT_SUBMIT): {}
        },
        "timeout_ms": 750,
        "optional": {
            "deadline_at_unix_micros": [super::HOOK_DIRECT_DEADLINE_AT_FEATURE],
            "include_worker_route": [FEATURE],
            "include_worker_continuation": [FEATURE, CONTINUATION_FEATURE],
            "via_daemon": [crate::hook_direct_counters::VIA_DAEMON_FEATURE],
            "lifecycle_only": [],
        }
    })
}

/// Project the exact answer and both generations of deferral. The worker
/// route is optional, but an unknown continuation can never authorize a retry.
pub(crate) fn reply_variants() -> Value {
    let routes = crate::hook_worker_route::delivery_plan();
    let mut names: Vec<_> = routes
        .as_object()
        .into_iter()
        .flat_map(|map| map.keys())
        .collect();
    names.sort_unstable();
    json!([
        {"schema": [HOOK_DIRECT_RESULT_SCHEMA], "outcome": [ANSWER], "edge": "object"},
        {"schema": [HOOK_DIRECT_RESULT_SCHEMA], "outcome": [DEFER], "reason": "string"},
        {"schema": [HOOK_DIRECT_RESULT_SCHEMA], "outcome": [DEFER], "reason": "string", "worker_route": names}
    ])
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookDirectRequestV1 {
    pub(crate) harness: String,
    pub(crate) guard_home: String,
    /// The `home` query parameter; without one the daemon uses its own.
    #[serde(default)]
    pub(crate) home_dir: Option<String>,
    /// The `workspace` query parameter the daemon path would receive.
    #[serde(default)]
    pub(crate) workspace: Option<String>,
    #[serde(default)]
    pub(crate) deadline_budget_ms: Option<u64>,
    /// Wall-clock deadline captured before the bridge sends the request. This
    /// lets the resident account for transport time before `answer` starts.
    #[serde(default)]
    pub(crate) deadline_at_unix_micros: Option<u64>,
    /// Set by a bridge that has already seen the daemon fail, asking the
    /// resident to answer only what the emergency-safe profile allows. An
    /// older bridge sends no such field and is read as `false`, which keeps
    /// the ordinary lane.
    #[serde(default)]
    pub(crate) emergency_safe_only: bool,
    /// Ask only the Claude approval-question lifecycle path. An unsettled
    /// question defers so the caller can run the ordinary daemon review once.
    #[serde(default)]
    pub(crate) lifecycle_only: bool,
    #[serde(default)]
    pub(crate) include_worker_route: bool,
    /// Older clients accept only the original four worker routes.
    #[serde(default)]
    pub(crate) include_worker_continuation: bool,
    /// Set by the daemon when it asks while reviewing the hook itself. The
    /// daemon records such a hook as its own route, so the resident counts
    /// it apart from the harness's direct answers. Diagnostics only.
    #[serde(default)]
    pub(crate) via_daemon: bool,
    pub(crate) payload: Value,
}

pub(crate) fn evaluate(
    request: HookDirectRequestV1,
    policy_store: &PolicySnapshotStore,
) -> Result<Vec<u8>, String> {
    let mut worker_route = request.include_worker_route.then(|| {
        request
            .payload
            .as_object()
            .map(|payload| {
                let event = crate::hook_payload_facts_op::runtime_event(payload);
                crate::hook_worker_route::select(&request.harness, &event, payload)
            })
            .unwrap_or(crate::hook_worker_route::DEFAULT)
    });
    // A sink asks for its receipt just before it starts a contained run.
    let starts_run = request
        .payload
        .as_object()
        .is_some_and(crate::hook_payload_facts_op::receipt_only);
    // A deferred hook is evaluated again by the daemon, so the loop counts this
    // attempt made are put back for the daemon to count the call once.
    let attempt = crate::edge_session_cascade::DirectAttempt::begin();
    // An Allow once is spent only once the answer is final, so a deferred
    // retry leaves it for the daemon instead of being asked about again.
    let _spend = super::saved_decision::consume::SpendLedger::begin();
    let outcome = crate::hook_direct_counters::counted(request, policy_store, |request, store| {
        // Every answer that reaches the hook has spent what it rests on.
        let answered = answer(request, store, &mut worker_route)?;
        super::saved_decision::consume::commit(None)
            .then_some(answered)
            .ok_or(super::HookDirectDefer::SavedDecision)
    });
    match &outcome {
        Ok(_) => attempt.answered(),
        Err(_) => attempt.deferred(),
    }
    if starts_run {
        crate::contained_denial_collector::await_listening();
    }
    let body = match outcome {
        Ok(edge) => json!({
            "schema": HOOK_DIRECT_RESULT_SCHEMA,
            "outcome": ANSWER,
            "edge": edge,
        }),
        Err(defer) => {
            let mut response = json!({
                "schema": HOOK_DIRECT_RESULT_SCHEMA,
                "outcome": DEFER,
                "reason": defer.code(),
            });
            if let Some(route) = worker_route {
                response["worker_route"] = json!(route);
            }
            response
        }
    };
    serde_json::to_vec(&body).map_err(|_| "direct_hook_result_encoding_failed".to_owned())
}
