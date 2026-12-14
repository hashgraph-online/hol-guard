//! Evaluate stored policy authoring examples against one compiled document.
//! This operation cannot open or update the policy store and never executes an event.

use std::collections::BTreeSet;

use guard_contracts::{
    canonical_policy_timestamp_nanos, PolicyDocumentDecisionRequestV1, PolicyDocumentEventV1,
    PolicyDocumentRowV1, POLICY_DOCUMENT_DECISION_MAX_ROWS,
    POLICY_DOCUMENT_DECISION_REQUEST_SCHEMA,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::policy_document_decide_op;
use crate::runner_authority_op::{KindResult, ERR_INVALID};

#[path = "policy_example_results.rs"]
mod results;

pub(crate) const FEATURE: &str = "native-policy-authoring-examples-v1";
const MAX_CASES: usize = 256;
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024 - 32 * 1024;
const RESPONSE_LIMIT: &str = "native_runner_authority_policy_examples_response_too_large";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    rows: Vec<PolicyDocumentRowV1>,
    now: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    name: Option<String>,
    expect: Expected,
    event: Option<PolicyDocumentEventV1>,
    event_error: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    effect: String,
    rule_id: Option<String>,
}

fn bounded(value: &str, max: usize) -> bool {
    !value.is_empty() && value.chars().take(max + 1).count() <= max
}

fn bounded_event(event: &PolicyDocumentEventV1) -> bool {
    bounded(&event.harness, 512)
        && !(event.artifact.is_some() && event.tool.is_some())
        && [
            event.artifact.as_deref(),
            event.publisher.as_deref(),
            event.workspace.as_deref(),
        ]
        .into_iter()
        .flatten()
        .all(|s| bounded(s, 512))
        && event.tool.as_deref().is_none_or(|tool| {
            matches!(
                tool.to_lowercase().as_str(),
                "file-read"
                    | "mcp"
                    | "mcp-tool"
                    | "package-request"
                    | "prompt"
                    | "prompt-env-read"
                    | "prompt-file"
                    | "tool-action"
                    | "shell"
            )
        })
        && event.at.as_deref().is_none_or(|time| bounded(time, 32))
}

pub(crate) fn dispatch(args: &Value) -> KindResult {
    let request: Request = Request::deserialize(args).map_err(|_| ERR_INVALID)?;
    if request.cases.len() > MAX_CASES || request.rows.len() > POLICY_DOCUMENT_DECISION_MAX_ROWS {
        return Err(ERR_INVALID);
    }
    let mut seen = BTreeSet::new();
    let mut evaluator = PolicyDocumentDecisionRequestV1 {
        schema: POLICY_DOCUMENT_DECISION_REQUEST_SCHEMA.to_owned(),
        request_id: String::new(),
        rows: request.rows,
        event: PolicyDocumentEventV1::default(),
        now: request.now,
    };
    let mut outcomes = Vec::with_capacity(request.cases.len());
    let mut response_bytes = 0_usize;
    let mut passed = 0_usize;
    for case in &request.cases {
        if !bounded(&case.id, 128)
            || !seen.insert(&case.id)
            || !case.name.as_deref().is_none_or(|name| bounded(name, 256))
            || !matches!(case.expect.effect.as_str(), "allow" | "block" | "default")
            || !case
                .expect
                .rule_id
                .as_deref()
                .is_none_or(|rule| bounded(rule, 128))
        {
            return Err(ERR_INVALID);
        }
        let example = results::Example {
            id: &case.id,
            name: case.name.as_deref(),
            expected_effect: &case.expect.effect,
            expected_rule_id: case.expect.rule_id.as_deref(),
        };
        let outcome = match (&case.event, &case.event_error) {
            (None, Some(message)) if bounded(message, 256) => example.invalid_event(message),
            (Some(event), None) if bounded_event(event) => {
                if canonical_policy_timestamp_nanos(event.at.as_deref().unwrap_or(&evaluator.now))
                    .is_none()
                {
                    example.invalid_event("Evaluation time must be a UTC timestamp.")
                } else {
                    evaluator.event = event.clone();
                    match policy_document_decide_op::evaluate(&evaluator) {
                        Ok(decision) => example.compare_decision(&decision).ok_or(ERR_INVALID)?,
                        Err(code) => return Ok(json!({"decision_error": code})),
                    }
                }
            }
            _ => return Err(ERR_INVALID),
        };
        response_bytes = response_bytes
            .saturating_add(serde_json::to_vec(&outcome).map_err(|_| ERR_INVALID)?.len() + 1);
        if response_bytes > MAX_RESPONSE_BYTES {
            return Err(RESPONSE_LIMIT);
        }
        passed += usize::from(outcome["status"] == "pass");
        outcomes.push(outcome);
    }
    let total = outcomes.len();
    Ok(json!({"total": total, "passed": passed, "failed": total - passed, "results": outcomes}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authoring_run_decides_in_order_and_counts_only_passes() {
        let input = json!({
            "rows": [],
            "now": "2026-12-01T12:00:00Z",
            "cases": [
                {"id":"catalog", "name": null, "expect":{"effect":"default","rule_id":null},
                 "event":{"harness":"codex","artifact":"fixture:public-catalog"}, "event_error":null},
                {"id":"invalid-date", "name":null, "expect":{"effect":"default","rule_id":null},
                 "event":{"harness":"codex","at":"2026-02-31T12:00:00Z"}, "event_error":null},
                {"id":"mismatch", "name":null, "expect":{"effect":"allow","rule_id":null},
                 "event":{"harness":"codex","artifact":"fixture:public-catalog"}, "event_error":null}
            ],
        });
        let answer = dispatch(&input).expect("authoring report");
        assert_eq!(answer["total"], 3);
        assert_eq!(answer["passed"], 1);
        assert_eq!(answer["failed"], 2);
        let rows = answer["results"].as_array().unwrap();
        assert_eq!(rows[0]["id"], "catalog");
        assert_eq!(rows[0]["status"], "pass");
        assert_eq!(rows[1]["actual"]["effect"], "error");
        assert_eq!(rows[2]["message"], "Expected effect allow, got default.");
    }

    #[test]
    fn policy_authoring_accepts_existing_case_insensitive_tool_names() {
        let data = json!({
            "rows": [],
            "now": "2026-12-01T00:00:00Z",
            "cases": [{
                "id": "prompt", "name": null, "expect": {"effect": "default", "rule_id": null},
                "event": {"harness": "codex", "tool": "Prompt"}, "event_error": null,
            }],
        });
        let report = dispatch(&data).expect("valid authoring tool name");
        assert_eq!(report["passed"], 1);
    }

    #[test]
    fn invalid_example_bindings_abort_the_whole_batch() {
        let example = json!({
            "id": "repeat", "name": null,
            "expect": {"effect": "default", "rule_id": null},
            "event": {"harness": "codex"},
            "event_error": null,
        });
        let mut payload =
            json!({"rows":[],"now":"2026-12-01T00:00:00Z","cases":[example, example]});
        assert_eq!(dispatch(&payload).unwrap_err(), ERR_INVALID);
        payload["cases"] = json!([example]);
        payload["cases"][0]["event_error"] = json!("one diagnostic");
        assert_eq!(dispatch(&payload).unwrap_err(), ERR_INVALID);
    }
}
