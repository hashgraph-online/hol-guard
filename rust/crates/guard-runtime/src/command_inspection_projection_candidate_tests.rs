use super::{oracle_encoding::encode, *};
use sha2::{Digest, Sha256};

fn req<'a>(v: &'a PyVal, k: &str) -> &'a PyVal {
    v.get(k).unwrap()
}
fn string(v: &PyVal, k: &str) -> String {
    req(v, k).as_str().unwrap().to_owned()
}
fn optional(v: &PyVal, k: &str) -> Option<String> {
    v.get(k).and_then(PyVal::as_str).map(str::to_owned)
}
fn flag(v: &PyVal, k: &str) -> bool {
    req(v, k) == &PyVal::Bool(true)
}
fn texts(v: &PyVal, k: &str) -> Vec<String> {
    req(v, k)
        .as_list()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}
fn fact_outcome(v: &PyVal) -> Outcome {
    if let Some(failure) = optional(v, "failure") {
        return Outcome::Unavailable {
            failed: failure != "review-unavailable",
            code: None,
            canonical: None,
        };
    }
    let c = req(v, "canonical");
    let canonical = Canonical {
        normalized: string(c, "normalized_text"),
        wrappers: texts(c, "wrapper_chain"),
        confidence: string(c, "confidence"),
        model: req(c, "model").clone(),
    };
    let n = req(v, "native");
    let native = Native {
        denied: optional(n, "decision").as_deref() == Some("deny"),
        minimum: optional(n, "minimum_action"),
        policy: optional(n, "policy_action"),
        reason: optional(n, "reason"),
        code: optional(n, "reason_code"),
        benign: flag(n, "explicitly_benign"),
        extension_error: n
            .get("command_extensions")
            .and_then(|v| v.get("evaluation_error"))
            .is_some_and(|v| v != &PyVal::Null),
    };
    let e = req(v, "evaluation");
    let evaluation = Evaluation {
        matched: flag(e, "matched"),
        floor: match string(e, "minimum_action").as_str() {
            "allow" => Floor::Allow,
            "monitor" => Floor::Monitor,
            "review" => Floor::Review,
            "block" => Floor::Block,
            other => panic!("unknown validated floor {other}"),
        },
        rule_id: optional(e, "controlling_rule_id"),
        reason: optional(e, "controlling_reason"),
        action_class: optional(e, "controlling_action_class"),
        risks: texts(e, "risk_classes"),
        matches: req(e, "matches")
            .as_list()
            .unwrap()
            .iter()
            .map(|m| Owned {
                extension_id: string(m, "extension_id"),
                rule_id: string(m, "rule_id"),
                extension: req(m, "extension").clone(),
                rule: req(m, "rule").clone(),
            })
            .collect(),
    };
    let parser = v
        .get("match")
        .filter(|m| m.as_dict().is_some())
        .map(|m| ParserMatch {
            action_class: optional(m, "action_class"),
            reason: optional(m, "reason"),
            wrappers: texts(m, "wrapper_chain"),
            command: string(m, "command_text"),
        });
    let risk = if parser.is_none() {
        Risk::NotRequested
    } else if optional(v, "risk").as_deref() == Some("unavailable") {
        Risk::Unavailable
    } else {
        Risk::Signals(req(v, "signals").as_list().unwrap().to_vec())
    };
    Outcome::Evaluated {
        canonical,
        native: Box::new(native),
        evaluation: Box::new(evaluation),
        parser,
        risk,
    }
}
fn digest(v: &PyVal) -> String {
    let mut bytes = Vec::new();
    encode(v, &mut bytes, true);
    format!("{:x}", Sha256::digest(bytes))
}
#[test]
fn complete_inspection_projection_matches_actual_python_oracle() {
    let fixture =
        crate::pyjson::parse_unique(include_str!("command_inspection_projection_oracle.json"))
            .unwrap();
    for case in req(&fixture, "cases").as_list().unwrap() {
        let facts = req(case, "facts");
        let name = string(facts, "name");
        let command = string(facts, "command");
        let result = project(&command, &fact_outcome(facts));
        if let Some(error) = optional(case, "error") {
            assert_eq!(result.unwrap_err(), error, "{name}");
        } else {
            let actual = result.unwrap();
            assert_eq!(digest(&actual), string(case, "expected_sha256"), "{name}");
            assert_eq!(
                string(&actual, "status"),
                string(case, "expected_status"),
                "{name}"
            );
            assert_eq!(
                string(&actual, "minimum_action"),
                string(case, "expected_minimum_action"),
                "{name}"
            );
        }
    }
    for row in req(&fixture, "direct").as_list().unwrap() {
        let canonical = req(row, "canonical");
        let canonical = canonical.as_dict().map(|_| Canonical {
            normalized: string(canonical, "normalized_text"),
            wrappers: texts(canonical, "wrapper_chain"),
            confidence: string(canonical, "confidence"),
            model: req(canonical, "model").clone(),
        });
        let outcome = Outcome::Unavailable {
            failed: flag(row, "failed"),
            code: optional(row, "code"),
            canonical,
        };
        let actual = project(&string(row, "command"), &outcome).unwrap();
        assert_eq!(digest(&actual), string(row, "expected_sha256"));
    }
    for row in req(&fixture, "readiness").as_list().unwrap() {
        let actual = readiness(
            &string(row, "code"),
            flag(row, "failed"),
            optional(row, "home").as_deref(),
        );
        assert_eq!(digest(&actual), string(row, "expected_sha256"));
    }
}
#[test]
fn limits_and_missing_risk_remain_conservative() {
    assert!(!exceeds_inspection_limit(&"x".repeat(32_768)));
    assert!(exceeds_inspection_limit(&"x".repeat(32_769)));
    assert!(!exceeds_inspection_limit(&"é".repeat(16_384)));
    assert!(exceeds_inspection_limit(&"é".repeat(16_385)));
    let fixture =
        crate::pyjson::parse_unique(include_str!("command_inspection_projection_oracle.json"))
            .unwrap();
    let row = req(&fixture, "cases")
        .as_list()
        .unwrap()
        .iter()
        .find(|row| string(req(row, "facts"), "name") == "ordered-ownership-parser")
        .unwrap();
    let mut outcome = fact_outcome(req(row, "facts"));
    let Outcome::Evaluated { risk, .. } = &mut outcome else {
        panic!("synthetic fixture invalid")
    };
    *risk = Risk::NotRequested;
    assert_eq!(
        project("synthetic text", &outcome).unwrap_err(),
        "inspection projection missing validated risk disposition"
    );
}

#[test]
fn rejected_terminal_reply_matches_the_explicit_python_unavailable_projection() {
    let actual = unavailable(
        "synthetic",
        None,
        false,
        Some("inspection_terminal_rejected"),
    );
    assert_eq!(
        digest(&actual),
        "78adffdd2045ee30fbd994c9f9b2ca259b7c7ebac31cea4b23f72e60c6418526"
    );
}

#[test]
fn original_oracle_encoder_keeps_finite_nested_floats() {
    let value = PyVal::List(vec![PyVal::Dict(vec![(
        "nested".to_owned(),
        PyVal::Float(1.25),
    )])]);
    let mut bytes = Vec::new();
    encode(&value, &mut bytes, true);
    assert_eq!(bytes.as_slice(), br#"[{"nested":1.25}]"#);
}

#[test]
fn uncertain_inspection_result_matches_explicit_python_projection() {
    let actual = unavailable(
        "synthetic",
        None,
        false,
        Some("inspection_result_unavailable"),
    );
    assert_eq!(
        digest(&actual),
        "6e2fe37f64bb773d5002c34876665e91bcfdc2c8da3ea55c7ef29d92dc83761e"
    );
}
