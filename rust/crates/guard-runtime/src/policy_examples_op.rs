//! Evaluate stored policy authoring examples against one compiled document.
//! This operation cannot open or update the policy store and never executes an event.

use std::collections::BTreeSet;

use guard_contracts::{
    canonical_policy_timestamp_nanos, PolicyDocumentEventV1, PolicyDocumentRowV1,
    POLICY_DOCUMENT_DECISION_MAX_ROWS,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::policy_document_decide_op::PreparedPolicyDocument;
use crate::runner_authority_op::{KindResult, ERR_INVALID};

#[path = "policy_example_results.rs"]
mod results;

pub(crate) const FEATURE: &str = "native-policy-authoring-examples-v1";
const MAX_CASES: usize = 256;
const MAX_BATCH_ROW_CHECKS: usize = 256 * 1024;
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024 - 32 * 1024;
const RESPONSE_LIMIT: &str = "native_runner_authority_policy_examples_response_too_large";
const WORK_LIMIT: &str = "native_runner_authority_policy_examples_work_limit";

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
    let valid_count = request
        .cases
        .iter()
        .filter(|case| case.event.is_some())
        .count();
    if request.rows.len().saturating_mul(valid_count) > MAX_BATCH_ROW_CHECKS {
        return Err(WORK_LIMIT);
    }
    let mut seen = BTreeSet::new();
    let mut evaluator = None;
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
                if canonical_policy_timestamp_nanos(event.at.as_deref().unwrap_or(&request.now))
                    .is_none()
                {
                    example.invalid_event("Evaluation time must be a UTC timestamp.")
                } else {
                    let prepared =
                        evaluator.get_or_insert_with(|| PreparedPolicyDocument::new(&request.rows));
                    let decision = match prepared {
                        Ok(evaluator) => evaluator.summary(event, &request.now),
                        Err(code) => Err(code.clone()),
                    };
                    match decision {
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
    fn bounded_batch_uses_the_shared_match_limit_without_explanations() {
        let row =
            json!({"harness":"codex","scope":"global","action":"allow","rule_id":"catalog-allow"});
        let rows = vec![row; guard_contracts::POLICY_DOCUMENT_MATCH_LIMIT + 1];
        let cases: Vec<Value> = (0..MAX_CASES).map(|i| json!({
            "id": format!("catalog-{i}"), "expect": {"effect": "block"}, "event": {"harness":"codex"},
        })).collect();
        let result =
            dispatch(&json!({"rows": rows, "now": "2026-12-01T12:00:00Z", "cases": cases}))
                .unwrap();
        assert_eq!(result["passed"], MAX_CASES);
        assert!(result["results"][0].get("candidates").is_none());
    }

    #[test]
    fn oversized_work_is_refused_before_evaluating_rows() {
        let rows = vec![
            json!({"harness":"codex","scope":"global","action":"allow","rule_id":"catalog-allow"});
            1025
        ];
        let cases = vec![
            json!({"id":"catalog", "expect":{"effect":"allow"}, "event":{"harness":"codex"}});
            MAX_CASES
        ];
        assert_eq!(
            dispatch(&json!({"rows": rows, "now":"2026-12-01T12:00:00Z", "cases": cases}))
                .unwrap_err(),
            WORK_LIMIT,
        );
    }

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
