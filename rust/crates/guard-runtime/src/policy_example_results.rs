//! Outcomes for stored policy authoring examples. They do not apply or persist policy.

use serde_json::{json, Value};

#[derive(Clone, Debug)]
pub struct Example<'a> {
    pub id: &'a str,
    pub name: Option<&'a str>,
    pub expected_effect: &'a str,
    pub expected_rule_id: Option<&'a str>,
}

impl Example<'_> {
    fn row(
        &self,
        status: &str,
        actual_effect: &str,
        actual_rule_id: Option<&str>,
        message: &str,
    ) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "status": status,
            "expected": {"effect": self.expected_effect, "ruleId": self.expected_rule_id},
            "actual": {"effect": actual_effect, "ruleId": actual_rule_id},
            "message": message,
        })
    }

    pub fn invalid_event(&self, message: &str) -> Value {
        self.row("fail", "error", None, message)
    }

    pub fn compare_decision(&self, decision: &Value) -> Option<Value> {
        let effect = decision.get("effect")?.as_str()?;
        let rule_id = match decision.get("ruleId")? {
            Value::Null => None,
            Value::String(rule_id) => Some(rule_id.as_str()),
            _ => return None,
        };
        let ambiguous = decision.get("ambiguous")?.as_bool()?;
        let (status, message) = if effect != self.expected_effect {
            (
                "fail",
                format!("Expected effect {}, got {effect}.", self.expected_effect),
            )
        } else if self
            .expected_rule_id
            .is_some_and(|rule| Some(rule) != rule_id)
        {
            (
                "fail",
                format!(
                    "Expected rule {}, got {}.",
                    self.expected_rule_id?,
                    rule_id.unwrap_or("no rule")
                ),
            )
        } else if self.expected_rule_id.is_some() && ambiguous {
            let tied = decision
                .get("tiedRuleIds")?
                .as_array()?
                .iter()
                .map(Value::as_str)
                .collect::<Option<Vec<_>>>()?
                .join(", ");
            ("ambiguous", format!("x_hol_tests_ambiguous: rule {} ties with {tied}; tighten a match so one rule wins.", rule_id?))
        } else {
            ("pass", "Decision matches.".to_owned())
        };
        Some(self.row(status, effect, rule_id, &message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effect_only_passes_even_when_rule_is_ambiguous() {
        let case = Example {
            id: "sample",
            name: None,
            expected_effect: "allow",
            expected_rule_id: None,
        };
        let decision = json!({"effect": "allow", "ruleId": "rule.a", "ambiguous": true, "tiedRuleIds": ["rule.b"]});
        assert_eq!(case.compare_decision(&decision).unwrap()["status"], "pass");
    }

    #[test]
    fn disagreement_preserves_effect_first_then_rule_then_ambiguity() {
        let case = Example {
            id: "sample",
            name: Some("Read the catalog"),
            expected_effect: "allow",
            expected_rule_id: Some("rule.a"),
        };
        let mut decision = json!({"effect": "block", "ruleId": null, "ambiguous": true, "tiedRuleIds": ["rule.b"]});
        assert_eq!(
            case.compare_decision(&decision).unwrap()["message"],
            "Expected effect allow, got block."
        );
        decision["effect"] = json!("allow");
        assert_eq!(
            case.compare_decision(&decision).unwrap()["message"],
            "Expected rule rule.a, got no rule."
        );
        decision["ruleId"] = json!("rule.a");
        assert_eq!(
            case.compare_decision(&decision).unwrap()["status"],
            "ambiguous"
        );
        decision["tiedRuleIds"] = json!([42]);
        assert!(case.compare_decision(&decision).is_none());
    }

    #[test]
    fn invalid_event_never_invents_a_rule_or_succeeds() {
        let case = Example {
            id: "bad-date",
            name: None,
            expected_effect: "default",
            expected_rule_id: None,
        };
        assert_eq!(
            case.invalid_event("Evaluation time must be a UTC timestamp."),
            json!({"id": "bad-date", "name": null, "status": "fail", "expected": {"effect": "default", "ruleId": null},
                "actual": {"effect": "error", "ruleId": null}, "message": "Evaluation time must be a UTC timestamp."})
        );
    }
}
