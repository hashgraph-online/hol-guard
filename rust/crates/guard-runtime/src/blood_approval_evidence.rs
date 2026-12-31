//! The finite approval-reuse evidence admitted by an unresolved Blood update.
//! The historical hook vectors omitted optional null fields. Current Rust and
//! Python evidence use those same fields, with explicit nulls or provenance.

use guard_command::effect_decision::GuardAction;
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BloodReuseFact {
    AcceptedAllow,
    RetainedReapproval,
    NoSavedDecision,
    Refused,
    Malformed,
}

pub(crate) fn blood_reuse_action(value: &Value) -> Option<GuardAction> {
    match value.as_str()? {
        "allow" => Some(GuardAction::Allow),
        "warn" => Some(GuardAction::Warn),
        "review" => Some(GuardAction::Review),
        "require-reapproval" => Some(GuardAction::RequireReapproval),
        "sandbox-required" => Some(GuardAction::SandboxRequired),
        "block" => Some(GuardAction::Block),
        _ => None,
    }
}

/// Even inconsistent evidence cannot lower a recognized restrictive action.
fn blood_reuse_floor(value: &Value) -> Option<GuardAction> {
    ["action", "current_action", "saved_action"]
        .into_iter()
        .filter_map(|key| value.get(key).and_then(blood_reuse_action))
        .max_by_key(|action| action.severity())
}

pub(crate) fn raise_blood_floor(floor: &mut GuardAction, fact: &Value) {
    if let Some(action) = blood_reuse_floor(fact) {
        if action.severity() > floor.severity() {
            *floor = action;
        }
    }
}

fn optional_text(value: &Value) -> bool {
    value.is_null() || value.is_string()
}

fn shaped(row: &Map<String, Value>) -> bool {
    row.get("action").and_then(blood_reuse_action).is_some()
        && row
            .get("current_action")
            .and_then(blood_reuse_action)
            .is_some()
        && row
            .get("saved_action")
            .is_none_or(|value| value.is_null() || blood_reuse_action(value).is_some())
        && row
            .get("original_current_type")
            .is_some_and(Value::is_string)
        && row.get("should_claim").is_some_and(Value::is_boolean)
        && row.get("status").is_some_and(Value::is_string)
        && row.get("reason_code").is_some_and(Value::is_string)
        && row.iter().all(|(key, value)| match key.as_str() {
            "action"
            | "status"
            | "reason_code"
            | "current_action"
            | "saved_action"
            | "should_claim"
            | "original_current_type" => true,
            "current_normalization_reason_code"
            | "saved_normalization_reason_code"
            | "original_current_action"
            | "original_saved_action"
            | "original_saved_type" => optional_text(value),
            "saved_artifact_hash_is_context_token" => value.is_null() || value.is_boolean(),
            _ => false,
        })
}

fn original_matches(value: &Value, normalized: Option<&Value>) -> bool {
    value.is_null()
        || normalized == Some(value)
        || (value == "ask" && normalized.is_some_and(|action| action == "review"))
}

/// Actual proof facts carry canonical actions and no unresolved normalization.
/// Missing optional fields are permitted by the historical serialized type.
fn canonical(row: &Map<String, Value>) -> bool {
    row["original_current_type"] == "str"
        && row
            .get("original_saved_type")
            .is_none_or(|value| value.is_null() || value == "str")
        && row
            .get("current_normalization_reason_code")
            .is_none_or(Value::is_null)
        && row
            .get("saved_normalization_reason_code")
            .is_none_or(Value::is_null)
        && row
            .get("original_current_action")
            .is_none_or(|value| original_matches(value, row.get("current_action")))
        && row
            .get("original_saved_action")
            .is_none_or(|value| original_matches(value, row.get("saved_action")))
        && row
            .get("saved_artifact_hash_is_context_token")
            .is_none_or(|value| value.is_null() || value == true)
}

/// Only these exact non-conflicting producer shapes can accompany a consumed
/// marked package approval. Unknown or malformed evidence is never authority.
pub(crate) fn blood_reuse_fact(value: &Value) -> BloodReuseFact {
    let Some(row) = value.as_object() else {
        return BloodReuseFact::Malformed;
    };
    if !shaped(row) {
        return BloodReuseFact::Malformed;
    }
    let status = row["status"].as_str().unwrap_or("");
    let code = row["reason_code"].as_str().unwrap_or("");
    let review = matches!(
        row["current_action"].as_str(),
        Some("review" | "require-reapproval")
    );
    let saved_allow = row
        .get("saved_action")
        .is_some_and(|value| value == "allow");
    match (status, code) {
        ("accepted", "approval_reuse_accepted")
            if canonical(row)
                && review
                && saved_allow
                && row["action"] == "allow"
                && row["should_claim"] == true =>
        {
            BloodReuseFact::AcceptedAllow
        }
        ("rejected", "approval_reuse_reapproval_required")
            if canonical(row)
                && review
                && saved_allow
                && matches!(
                    row["action"].as_str(),
                    Some("review" | "require-reapproval")
                )
                && row["should_claim"] == false =>
        {
            BloodReuseFact::RetainedReapproval
        }
        ("not-applicable", "approval_reuse_no_saved_decision")
            if canonical(row)
                && row.get("saved_action").is_none_or(Value::is_null)
                && row["action"] == row["current_action"]
                && row["should_claim"] == false =>
        {
            BloodReuseFact::NoSavedDecision
        }
        ("accepted", "approval_reuse_saved_block")
            if row["action"] == "block"
                && row
                    .get("saved_action")
                    .is_some_and(|value| value == "block")
                && row["should_claim"] == false =>
        {
            BloodReuseFact::Refused
        }
        ("not-applicable", "approval_reuse_current_action_not_review")
            if row["should_claim"] == false =>
        {
            BloodReuseFact::Refused
        }
        (
            "rejected",
            "approval_reuse_integrity_failure"
            | "approval_reuse_identity_changed"
            | "approval_reuse_content_changed"
            | "approval_reuse_capability_changed"
            | "approval_reuse_policy_changed"
            | "approval_reuse_sandbox_changed"
            | "approval_reuse_current_action_unknown"
            | "approval_reuse_saved_action_unknown"
            | "approval_reuse_current_block"
            | "approval_reuse_sandbox_required"
            | "approval_reuse_saved_action_not_allow"
            | "approval_reuse_expired"
            | "approval_reuse_claim_failed"
            | "approval_reuse_launch_identity_unverified"
            | "approval_reuse_context_changed_after_claim",
        ) if row["should_claim"] == false => BloodReuseFact::Refused,
        _ => BloodReuseFact::Malformed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn legacy_allow() -> Value {
        json!({
            "action": "allow", "current_action": "review", "original_current_type": "str",
            "reason_code": "approval_reuse_accepted", "saved_action": "allow",
            "should_claim": true, "status": "accepted",
        })
    }

    #[test]
    fn old_and_current_exact_evidence_shapes_are_recognized() {
        let legacy = legacy_allow();
        assert_eq!(blood_reuse_fact(&legacy), BloodReuseFact::AcceptedAllow);
        let mut current = legacy;
        current["original_saved_type"] = json!("str");
        current["original_current_action"] = json!("review");
        current["original_saved_action"] = json!("allow");
        current["current_normalization_reason_code"] = Value::Null;
        current["saved_normalization_reason_code"] = Value::Null;
        current["saved_artifact_hash_is_context_token"] = json!(true);
        assert_eq!(blood_reuse_fact(&current), BloodReuseFact::AcceptedAllow);
        // The action lattice's historical exact alias is the only alternate
        // spelling whose normalized original carries no uncertainty.
        current["original_current_action"] = json!("ask");
        assert_eq!(blood_reuse_fact(&current), BloodReuseFact::AcceptedAllow);
        current["original_current_action"] = json!("review");

        current["action"] = json!("require-reapproval");
        current["reason_code"] = json!("approval_reuse_reapproval_required");
        current["status"] = json!("rejected");
        current["should_claim"] = json!(false);
        assert_eq!(
            blood_reuse_fact(&current),
            BloodReuseFact::RetainedReapproval
        );

        let no_saved = json!({
            "action": "review", "current_action": "review", "original_current_type": "str",
            "reason_code": "approval_reuse_no_saved_decision",
            "should_claim": false, "status": "not-applicable",
        });
        assert_eq!(blood_reuse_fact(&no_saved), BloodReuseFact::NoSavedDecision);
    }

    #[test]
    fn incomplete_unknown_and_contradictory_facts_never_supply_proof() {
        for value in [Value::Null, json!(true), json!([]), json!({})] {
            assert_eq!(blood_reuse_fact(&value), BloodReuseFact::Malformed);
        }
        for (key, value) in [
            ("status", json!("unknown")),
            ("reason_code", json!("approval_reuse_unknown")),
            ("action", json!("block")),
            ("saved_action", json!("block")),
            ("should_claim", json!(false)),
            ("original_current_type", json!(1)),
            ("original_saved_type", json!("int")),
            ("original_current_action", json!("ALLOW")),
            ("saved_artifact_hash_is_context_token", json!(false)),
            ("unexpected", json!("extra")),
        ] {
            let mut malformed = legacy_allow();
            malformed[key] = value;
            assert_eq!(
                blood_reuse_fact(&malformed),
                BloodReuseFact::Malformed,
                "{key}"
            );
        }
        let mut missing = legacy_allow();
        missing.as_object_mut().unwrap().remove("current_action");
        assert_eq!(blood_reuse_fact(&missing), BloodReuseFact::Malformed);
        for field in ["current_action", "saved_action"] {
            let mut contradiction = legacy_allow();
            contradiction[field] = json!("block");
            assert_eq!(blood_reuse_fact(&contradiction), BloodReuseFact::Malformed);
            assert_eq!(blood_reuse_floor(&contradiction), Some(GuardAction::Block));
            contradiction[field] = json!("sandbox-required");
            assert_eq!(
                blood_reuse_floor(&contradiction),
                Some(GuardAction::SandboxRequired)
            );
        }
    }
}
