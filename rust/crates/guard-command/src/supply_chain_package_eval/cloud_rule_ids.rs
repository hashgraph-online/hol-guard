//! Rule and exception ids behind a Guard Cloud package decision.
//!
//! Guard Cloud names the policy rule that set a package's action in a
//! `policyRuleId` on that package's reasons. The local evaluation reports it as
//! `matched_rule_id`, and as `exception_id` when the rule is an approved package
//! exception that allowed the install. The ids are evidence only: the decision
//! itself always comes from Guard Cloud's `decision`.

use serde_json::{Map, Value};

use super::EvaluationDraft;

const EXCEPTION_RULE_PREFIX: &str = "exception:";

fn rule_id_in(reasons: Option<&Value>) -> Option<String> {
    reasons?.as_array()?.iter().find_map(|reason| {
        reason
            .get("policyRuleId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
    })
}

/// The rule that decided `decision`: the first `policyRuleId` on a package whose
/// own decision matches, then the first on the response's top-level reasons.
pub(super) fn cloud_matched_rule_id(
    payload: &Map<String, Value>,
    packages: &[Map<String, Value>],
    decision: &str,
) -> Option<String> {
    packages
        .iter()
        .filter(|package| package.get("decision").and_then(Value::as_str) == Some(decision))
        .find_map(|package| rule_id_in(package.get("reasons")))
        .or_else(|| rule_id_in(payload.get("reasons")))
}

/// The approved package exception that allowed the install, if one did.
pub(super) fn cloud_exception_id(matched_rule_id: Option<&str>, decision: &str) -> Option<String> {
    matched_rule_id
        .filter(|id| decision == "allow" && id.starts_with(EXCEPTION_RULE_PREFIX))
        .map(str::to_owned)
}

/// Fill a Guard Cloud draft's `matched_rule_id` and `exception_id` from its
/// packages and decision. Leaves the decision itself unchanged.
pub(super) fn set_cloud_rule_ids(draft: &mut EvaluationDraft, payload: &Map<String, Value>) {
    draft.matched_rule_id = cloud_matched_rule_id(payload, &draft.packages, &draft.decision);
    draft.exception_id = cloud_exception_id(draft.matched_rule_id.as_deref(), &draft.decision);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn object(value: Value) -> Map<String, Value> {
        value.as_object().cloned().expect("object")
    }

    #[test]
    fn names_the_default_rule_behind_a_cloud_block() {
        let package = object(json!({
            "decision": "block",
            "reasons": [
                {"code": "policy_rule_match", "policyRuleId": "default-npm-high-block"},
                {"code": "package_signal_severity", "source": "package_signals"}
            ]
        }));
        let payload = object(json!({"decision": "block", "reasons": []}));
        let matched = cloud_matched_rule_id(&payload, &[package], "block");
        assert_eq!(matched.as_deref(), Some("default-npm-high-block"));
        assert_eq!(cloud_exception_id(matched.as_deref(), "block"), None);
    }

    #[test]
    fn reports_the_exception_that_allowed_an_install() {
        let allowed = object(json!({
            "decision": "allow",
            "reasons": [{"code": "policy_rule_match", "policyRuleId": "exception:req-1"}]
        }));
        let payload = object(json!({"decision": "allow"}));
        let matched = cloud_matched_rule_id(&payload, &[allowed], "allow");
        assert_eq!(matched.as_deref(), Some("exception:req-1"));
        assert_eq!(
            cloud_exception_id(matched.as_deref(), "allow").as_deref(),
            Some("exception:req-1")
        );
    }

    #[test]
    fn prefers_the_package_that_set_the_decision() {
        let allowed = object(json!({
            "decision": "allow",
            "reasons": [{"policyRuleId": "exception:req-1"}]
        }));
        let blocked = object(json!({
            "decision": "block",
            "reasons": [{"policyRuleId": "default-npm-critical-block"}]
        }));
        let payload = object(json!({"decision": "block"}));
        let matched = cloud_matched_rule_id(&payload, &[allowed, blocked], "block");
        assert_eq!(matched.as_deref(), Some("default-npm-critical-block"));
    }

    #[test]
    fn falls_back_to_top_level_reasons_and_ignores_blank_ids() {
        let package = object(json!({"decision": "warn", "reasons": [{"policyRuleId": "  "}]}));
        let payload = object(json!({
            "decision": "warn",
            "reasons": [{"policyRuleId": "team-warn"}]
        }));
        assert_eq!(
            cloud_matched_rule_id(&payload, &[package], "warn").as_deref(),
            Some("team-warn")
        );
        let bare = object(json!({"decision": "monitor"}));
        assert_eq!(cloud_matched_rule_id(&bare, &[], "monitor"), None);
    }

    #[test]
    fn an_exception_rule_on_a_non_allow_decision_is_not_an_exception() {
        assert_eq!(cloud_exception_id(Some("exception:req-1"), "block"), None);
        assert_eq!(cloud_exception_id(Some("team-allow"), "allow"), None);
    }

    #[test]
    fn set_cloud_rule_ids_fills_the_draft_from_its_packages() {
        let package = object(json!({
            "decision": "allow",
            "reasons": [{"policyRuleId": "exception:req-7"}]
        }));
        let mut draft = EvaluationDraft {
            decision: "allow".to_owned(),
            packages: vec![package],
            ..Default::default()
        };
        set_cloud_rule_ids(&mut draft, &object(json!({"decision": "allow"})));
        assert_eq!(draft.matched_rule_id.as_deref(), Some("exception:req-7"));
        assert_eq!(draft.exception_id.as_deref(), Some("exception:req-7"));
        assert_eq!(draft.decision, "allow");
    }
}
