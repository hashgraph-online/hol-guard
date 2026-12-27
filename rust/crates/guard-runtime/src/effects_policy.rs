//! `hol-guard effects policy` and `GET /v1/effects/policy`: the stored
//! effect policy, read back for people (GSB-T165).
//!
//! The policy file stays the interface for changing rules; this only shows
//! it. For each rule it gives the classes the rule selects and how many
//! target digests it names, never the digests: `null` when it names none
//! and so applies to every target, `0` when its list is empty and it
//! applies to none. For each class it gives the
//! tier's default outcome, whether a rule may relax it, and the outcome an
//! effect without a named target gets under the stored rules alone and with
//! the strict profile's preset added. A file that does not load is shown as
//! such: no new broker session opens, so no class has an outcome.

use std::path::Path;

use guard_contracts::{
    selects, strict_preset, EffectPolicyOutcome, EffectPolicySet, EffectPolicyV1, EffectRegistry,
};
use guard_egress_broker::effect_policy_file;
use serde_json::{json, Value};

pub(crate) const SCHEMA: &str = "guard-effects-policy.v1";

/// The stored policy under `guard_home`, as JSON.
pub(crate) fn view(guard_home: &Path) -> Value {
    let registry = EffectRegistry::built_in();
    let stored = effect_policy_file::stored_document(guard_home);
    let (state, error, policies) = match &stored {
        Ok(document) if document.policies.is_empty() => ("none", None, &[][..]),
        Ok(document) => ("loaded", None, document.policies.as_slice()),
        Err(code) => ("invalid", Some(*code), &[][..]),
    };
    let compiled = |extra: &[EffectPolicyV1]| {
        let mut all = policies.to_vec();
        all.extend_from_slice(extra);
        EffectPolicySet::compile(registry, &all).ok()
    };
    let (plain, strict) = if error.is_some() {
        (None, None)
    } else {
        (compiled(&[]), compiled(&[strict_preset().clone()]))
    };
    let outcome = |set: &Option<EffectPolicySet>, class: &str, tier| {
        set.as_ref()
            .map(|set| label(set.outcome(registry, class, tier, None)))
    };
    let classes: Vec<Value> = registry
        .classes()
        .map(|class| {
            let id = class.id.as_str();
            json!({
                "class": id,
                "summary": class.summary,
                "default": label(EffectPolicyOutcome::default_for(class.tier)),
                "relaxable": class.relaxable,
                "outcome": outcome(&plain, id, class.tier),
                "strict": outcome(&strict, id, class.tier),
            })
        })
        .collect();
    json!({
        "schema": SCHEMA,
        "state": state,
        "error": error,
        "policies": policies.iter().map(|policy| document(registry, policy)).collect::<Vec<_>>(),
        "strict_preset": document(registry, strict_preset()),
        "classes": classes,
    })
}

fn document(registry: &EffectRegistry, policy: &EffectPolicyV1) -> Value {
    let rules: Vec<Value> = policy
        .rules
        .iter()
        .map(|rule| {
            let selected: Vec<&str> = registry
                .classes()
                .map(|class| class.id.as_str())
                .filter(|class| rule.classes.iter().any(|selector| selects(selector, class)))
                .collect();
            json!({
                "id": rule.id,
                "classes": rule.classes,
                "selects": selected,
                "targets": rule.target_digests.as_ref().map(Vec::len),
                "outcome": label(rule.outcome),
            })
        })
        .collect();
    json!({
        "id": policy.id,
        "source": serde_json::to_value(policy.source).unwrap_or(Value::Null),
        "rules": rules,
    })
}

fn label(outcome: EffectPolicyOutcome) -> &'static str {
    match outcome {
        EffectPolicyOutcome::Silent => "silent",
        EffectPolicyOutcome::Notify => "notify",
        EffectPolicyOutcome::Held => "held",
        EffectPolicyOutcome::Denied => "denied",
    }
}

/// The view as text for `hol-guard effects policy`.
pub(crate) fn render(view: &Value) -> String {
    let text = |value: &Value| value.as_str().unwrap_or("").to_owned();
    let mut out = match view["state"].as_str() {
        Some("invalid") => {
            return format!(
                "The effect policy file does not load ({}). No new sandbox network session can \
open until it is fixed or removed.\n",
                text(&view["error"])
            )
        }
        Some("loaded") => String::new(),
        _ => "No effect policy is stored: every class keeps its default.\n".to_owned(),
    };
    for policy in view["policies"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "policy {} ({})\n",
            text(&policy["id"]),
            text(&policy["source"])
        ));
        for rule in policy["rules"].as_array().into_iter().flatten() {
            let list = |key: &str| -> Vec<String> {
                rule[key]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(text)
                    .collect()
            };
            let (classes, selects) = (list("classes"), list("selects"));
            let picked = if selects == classes {
                String::new()
            } else if selects.is_empty() {
                " [selects no class]".to_owned()
            } else {
                format!(" [selects {}]", selects.join(", "))
            };
            let scope = match rule["targets"].as_u64() {
                None => "any target".to_owned(),
                Some(0) => "no target: the rule never applies".to_owned(),
                Some(targets) => format!(
                    "{targets} named target{}",
                    if targets == 1 { "" } else { "s" }
                ),
            };
            out.push_str(&format!(
                "  rule {}: {}{picked} -> {} ({scope})\n",
                text(&rule["id"]),
                classes.join(", "),
                text(&rule["outcome"]),
            ));
        }
    }
    out.push_str(
        "Classes, for effects with no named target (default, relaxable, with your rules, with \
the strict preset):\n",
    );
    for class in view["classes"].as_array().into_iter().flatten() {
        let changed = if class["outcome"] == class["default"] {
            ""
        } else {
            "  (changed)"
        };
        out.push_str(&format!(
            "  {}: {}, {}, {}, {}{changed}\n",
            text(&class["class"]),
            text(&class["default"]),
            if class["relaxable"] == true {
                "relaxable"
            } else {
                "fixed"
            },
            text(&class["outcome"]),
            text(&class["strict"]),
        ));
    }
    out
}

#[cfg(test)]
#[path = "effects_policy_tests.rs"]
mod tests;
