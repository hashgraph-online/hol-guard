//! Retain the old runner's exact JSON-depth/collection and response bounds
//! before any verification writes. The operation is pure, so no external
//! call or home access is needed to exercise its real envelope contract.

use guard_contracts::{
    RunnerAuthorityRequestV1, RunnerAuthorityResultV1, RUNNER_AUTHORITY_REQUEST_SCHEMA,
    RUNNER_AUTHORITY_RESULT_SCHEMA,
};
use serde_json::{json, Value};

pub(super) fn answer(inputs: &Value) -> Option<Value> {
    // The old client used a UUID hex id and an actual local home path. The
    // enclosing verifier reserves one MiB for the path's canonical escaping.
    // A fixed nonempty home here selects only the pure workspace verdict,
    // never a home-reading runner kind.
    let envelope = json!({
        "operation": "runner_authority",
        "request": {
            "schema": RUNNER_AUTHORITY_REQUEST_SCHEMA,
            "request_id": "00000000000000000000000000000000",
            "guard_home": "/workspace-fix-verification",
            "kind": "workspace_fix_verify",
            "args": inputs,
        },
        "deadline_budget_ms": 5000,
    });
    // A strict parse at the real envelope depth preserves the previous
    // transport's 32-level and 4096-item rules, including nested collections.
    let strict = crate::strict_json_value(&serde_json::to_vec(&envelope).ok()?).ok()?;
    let request: RunnerAuthorityRequestV1 =
        serde_json::from_value(strict.get("request")?.clone()).ok()?;
    // Use the same evaluator and actual reply encoder. A request digest or
    // response-size refusal cannot silently produce a successful verdict.
    let bytes = crate::runner_authority_op::evaluate_runner_authority(&request).ok()?;
    let response: RunnerAuthorityResultV1 = serde_json::from_slice(&bytes).ok()?;
    if response.schema != RUNNER_AUTHORITY_RESULT_SCHEMA
        || response.request_id != request.request_id
        || response.request_sha256 != crate::runner_authority_op::request_digest(&request).ok()?
        || response.status != "ok"
        || response.code != "ok"
    {
        return None;
    }
    response.payload
}
