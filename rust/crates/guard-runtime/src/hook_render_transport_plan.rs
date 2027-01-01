//! Transport limits shared with installed clients.
use super::UNAVAILABLE_KINDS;
use serde_json::{json, Map, Value};

pub(super) fn render_transport() -> Value {
    use crate::hook_render_op::{CONTAINMENT_CLI_COMMAND, CONTAINMENT_CLI_FEATURE};
    use guard_contracts::{
        hook_render_max_bytes, HOOK_RENDER_FEATURE, HOOK_RENDER_REQUEST_SCHEMA,
        HOOK_RENDER_RESULT_SCHEMA,
    };

    let limits: Map<String, Value> = [
        "*",
        "cli_hook_emit",
        "cursor_shell_route",
        "binding_recording_only",
        "hermes_bridge",
        "muse_bridge",
        "saved_approval",
        "package_review_settle",
        "review_reuse",
        "unavailable_event",
        "unavailable_event_failure_reason",
        "exact_command_block",
    ]
    .into_iter()
    .map(|kind| (kind.to_owned(), json!(hook_render_max_bytes(kind))))
    .collect();
    json!({
        "feature": HOOK_RENDER_FEATURE,
        "request": HOOK_RENDER_REQUEST_SCHEMA,
        "result": HOOK_RENDER_RESULT_SCHEMA,
        "containment_feature": CONTAINMENT_CLI_FEATURE,
        "containment_command": CONTAINMENT_CLI_COMMAND,
        "site_review": [
            crate::hook_direct::saved_decision::site_grant::BROWSER_REVIEW_CODE,
            crate::policy_enforcement::BROWSER_REAPPROVAL_REASON,
        ],
        "limits": limits,
        "timeout_ms": 5000,
        "probe": {"kind": "cursor_shell_route", "op": "answer", "key": "probe_budget_ms", "timeout_ms": 9000},
        "failure_timeout_ms": 250,
        "failure_kinds": ["availability_response", "fail_closed_verdict", "fail_closed_review_verdict"],
        "outcomes": ["document", "silent", "fallback"],
        "policy_status": "structured_outage",
        "unavailable": UNAVAILABLE_KINDS,
        "verdict": ["fail_closed_verdict", "fail_closed_review_verdict"],
    })
}
