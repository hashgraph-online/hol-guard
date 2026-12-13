//! Read-only replay of the facts a receipt actually records against the current policy.

use std::time::Instant;

use chrono::{DateTime, NaiveDate, NaiveDateTime, SecondsFormat, Utc};
use guard_contracts::{
    PolicyDocumentDecisionRequestV1, PolicyDocumentEventV1, PolicyDocumentRowV1,
    POLICY_DOCUMENT_DECISION_REQUEST_SCHEMA,
};
use serde_json::{json, Value};

pub(crate) const FEATURE: &str = "policy-receipt-explanation-v1";
pub(super) const QUERY: &str = "receipt_explain";
const NOT_EVALUABLE: &str = "receipt_not_evaluable";
const MISSING_SCOPES: &str = "publisher_and_workspace_scopes_not_replayed";
const BUSINESS_RULES: &str = "business_rules_not_evaluated_locally";

#[cfg(test)]
#[path = "policy_receipt_explain_tests.rs"]
mod tests;

pub(super) fn query(input: &Value, deadline: Instant) -> Value {
    let Some(summary) = input["summary"].as_bool() else {
        return json!({"error": {"type": "ValueError", "message": "policy_receipt_explanation_invalid"}});
    };
    let receipt = &input["receipt"];
    let mut answer = if summary {
        json!({"rule_id": null, "effect": "default", "description": null,
            "evaluated_against": "current_policy"})
    } else {
        json!({"decisionId":input["receipt_id"], "evaluatedAgainst":"current_policy",
            "receipt": {"harness":receipt["harness"], "artifactId":receipt["artifact_id"],
                "recordedDecision":receipt["policy_decision"], "timestamp":receipt["timestamp"]}})
    };
    match replay(input, receipt, deadline) {
        Err(note) => answer["note"] = json!(note),
        Ok(Evaluation {
            mut decision,
            digest,
            document_id,
            description,
            missing_context,
        }) => {
            if missing_context {
                answer["note"] = json!(MISSING_SCOPES);
            }
            if summary {
                answer["effect"] = decision["effect"].take();
                answer["rule_id"] = decision["ruleId"].take();
                answer["description"] = description;
                answer["ambiguous"] = decision["ambiguous"].take();
                answer["policy_digest"] = digest;
            } else {
                decision["document"] = json!({"id":document_id, "digest":digest});
                answer["decision"] = decision;
            }
        }
    }
    json!({"ok": answer})
}

struct Evaluation {
    decision: Value,
    digest: Value,
    document_id: Value,
    description: Value,
    missing_context: bool,
}

fn replay(input: &Value, receipt: &Value, deadline: Instant) -> Result<Evaluation, &'static str> {
    let dto = &input["document"];
    let rules = dto["rules"].as_array().ok_or(NOT_EVALUABLE)?;
    if rules.iter().any(|rule| {
        rule["match"]["extensions"].as_array().is_some_and(|pairs| {
            pairs
                .iter()
                .any(|pair| pair[0].as_str() == Some("business"))
        })
    }) {
        return Err(BUSINESS_RULES);
    }
    let mut rows = native("compile_dto", &json!({"dto":dto}), deadline)?;
    if rows["error"]["code"] == "command_expression_requires_guard_3_1_runtime" {
        let mut portable = dto.clone();
        portable["rules"] = Value::Array(
            rules
                .iter()
                .filter(|rule| rule["match"]["command_expression"].is_null())
                .cloned()
                .collect(),
        );
        rows = native("compile_dto", &json!({"dto":portable}), deadline)?;
    }
    let rows = compiled_rows(&rows["ok"]).ok_or(NOT_EVALUABLE)?;
    let missing_context = rows
        .iter()
        .any(|row| matches!(row.scope.as_str(), "workspace" | "publisher"));
    let event = PolicyDocumentEventV1 {
        harness: nonempty_field(&receipt["harness"]).ok_or(NOT_EVALUABLE)?,
        artifact: nonempty_field(&receipt["artifact_id"]),
        at: canonical_receipt_time(&receipt["timestamp"]),
        ..Default::default()
    };
    if event.harness.chars().count() > 512
        || event
            .artifact
            .as_ref()
            .is_some_and(|value| value.chars().count() > 512)
    {
        return Err(NOT_EVALUABLE);
    }
    let request = PolicyDocumentDecisionRequestV1 {
        schema: POLICY_DOCUMENT_DECISION_REQUEST_SCHEMA.to_owned(),
        request_id: String::new(),
        rows,
        event,
        now: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
    };
    deadline_ok(deadline)?;
    let decision =
        crate::policy_document_decide_op::evaluate(&request).map_err(|_| NOT_EVALUABLE)?;
    let description = decision["ruleId"]
        .as_str()
        .and_then(|id| rules.iter().find(|rule| rule["id"].as_str() == Some(id)))
        .map_or(Value::Null, |rule| rule["description"].clone());
    let mapped = native(
        "to_mapping",
        &json!({"class_name":"GuardPolicyDocument","dto":dto}),
        deadline,
    )?;
    let map = mapped.get("ok").ok_or(NOT_EVALUABLE)?;
    let hashed = native("digest", &json!({"value":map}), deadline)?;
    let digest = hashed.get("ok").cloned().ok_or(NOT_EVALUABLE)?;
    Ok(Evaluation {
        decision,
        digest,
        document_id: dto["metadata"]["id"].clone(),
        description,
        missing_context,
    })
}

fn deadline_ok(deadline: Instant) -> Result<(), &'static str> {
    (Instant::now() < deadline)
        .then_some(())
        .ok_or(NOT_EVALUABLE)
}

fn native(query: &str, input: &Value, deadline: Instant) -> Result<Value, &'static str> {
    guard_command::policy_document::evaluate(query, input, deadline).map_err(|_| NOT_EVALUABLE)
}

fn compiled_rows(value: &Value) -> Option<Vec<PolicyDocumentRowV1>> {
    value
        .as_array()?
        .iter()
        .map(|row| {
            let decision = row.get("decision")?;
            Some(PolicyDocumentRowV1 {
                rule_id: row["rule_id"].as_str()?.to_owned(),
                action: decision["action"].as_str()?.to_owned(),
                harness: decision["harness"].as_str()?.to_owned(),
                scope: decision["scope"].as_str()?.to_owned(),
                artifact_id: text(&decision["artifact_id"]),
                artifact_hash: text(&decision["artifact_hash"]),
                workspace: text(&decision["workspace"]),
                publisher: text(&decision["publisher"]),
                expires_at: text(&decision["expires_at"]),
            })
        })
        .collect()
}

fn text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

fn nonempty_field(value: &Value) -> Option<String> {
    value
        .as_str()
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// Store receipts are ISO dates/times; legacy rows can carry a naive value or
/// an explicit offset. The replay clock historically used UTC whole seconds.
fn canonical_receipt_time(value: &Value) -> Option<String> {
    let time = value.as_str()?;
    if time.len() > 64 {
        return None;
    }
    let utc = DateTime::parse_from_rfc3339(time)
        .or_else(|_| DateTime::parse_from_str(time, "%Y-%m-%dT%H:%M:%S%.f%#z"))
        .or_else(|_| DateTime::parse_from_str(time, "%Y-%m-%d %H:%M:%S%.f%#z"))
        .map(|date| date.with_timezone(&Utc))
        .ok()
        .or_else(|| {
            ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"]
                .iter()
                .find_map(|format| NaiveDateTime::parse_from_str(time, format).ok())
                .map(|date| date.and_utc())
        })
        .or_else(|| {
            NaiveDate::parse_from_str(time, "%Y-%m-%d")
                .ok()?
                .and_hms_opt(0, 0, 0)
                .map(|date| date.and_utc())
        })?;
    Some(utc.to_rfc3339_opts(SecondsFormat::Secs, true))
}
