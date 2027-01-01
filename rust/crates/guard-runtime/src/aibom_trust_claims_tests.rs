use serde_json::{json, Value};

use super::*;

/// Requests with the answers the Python claim builders gave for the same item.
const VECTORS: &str = include_str!("../testdata/aibom_trust_claims/vectors.json");

fn vectors() -> Vec<Value> {
    serde_json::from_str::<Value>(VECTORS)
        .expect("vectors parse")
        .as_array()
        .expect("vector list")
        .clone()
}

fn vector(name: &str) -> Value {
    vectors()
        .into_iter()
        .find(|vector| vector["name"] == name)
        .expect("named vector")
}

#[test]
fn every_vector_answers_what_the_python_builders_built() {
    for vector in vectors() {
        let answer = dispatch(&vector["request"]).expect("claims answer");
        assert_eq!(answer, vector["expected"], "{}", vector["name"]);
    }
}

#[test]
fn a_later_run_of_the_same_scanner_replaces_the_earlier_layer() {
    let answer = dispatch(&vector("skill")["request"]).expect("claims answer");
    let layers = answer["layers"].as_array().expect("layers");
    assert_eq!(layers.len(), 2);
    assert_eq!(layers[0]["layerType"], "local_baseline");
    assert_eq!(layers[1]["status"], "error");
    assert!(layers[1]["trustScore"].is_null());
}

#[test]
fn reported_severity_counts_win_over_the_findings() {
    let answer = dispatch(&vector("mcp")["request"]).expect("claims answer");
    let layer = &answer["layers"][0];
    assert_eq!(
        layer["metadata"]["findingsBySeverity"],
        json!({"critical": 0, "high": 1, "medium": 0, "low": 0})
    );
    assert_eq!(layer["trustScore"], 88);
    assert_eq!(answer["local_security"]["safety"]["targetsScanned"], 0);
}

#[test]
fn a_changed_finding_changes_the_security_evidence_hash() {
    let mut request = vector("skill")["request"].clone();
    let before = dispatch(&request).expect("claims answer");
    request["security"]["findings"][0]["description"] = json!("Runs wget");
    let after = dispatch(&request).expect("claims answer");
    assert_ne!(
        before["local_security"]["metadata"]["evidenceHash"],
        after["local_security"]["metadata"]["evidenceHash"]
    );
    assert_eq!(before["resolution"], after["resolution"]);
}

#[test]
fn the_domain_keeps_at_most_32_components() {
    let mut request = vector("skill")["request"].clone();
    let component = json!({"key": "k", "score": 50, "rationale": "r", "evidence": []});
    let first = vec![component.clone(); 30];
    let second = vec![component; 5];
    request["domain"]["adapters"] = json!([
        {"adapter_id": "a", "label": "A", "weight": 0.5, "emitted": true, "components": first},
        {"adapter_id": "b", "label": "B", "weight": 0.5, "emitted": true, "components": second},
    ]);
    let answer = dispatch(&request).expect("claims answer");
    let components = answer["resolution"]["trustComponents"]
        .as_array()
        .expect("components");
    assert_eq!(components.len(), MAX_DOMAIN_COMPONENTS);
    assert_eq!(components[31]["componentId"], "b:k");
    assert!(components[0].get("evidence").is_none());
    assert_eq!(
        answer["resolution"]["metadata"]["evidence"]["componentCount"],
        32
    );
}

#[test]
fn malformed_requests_are_invalid() {
    let good = vector("skill")["request"].clone();
    let mut cases = vec![json!([]), json!({"domain": null, "cisco_layers": []})];
    for (pointer, value) in [
        ("/cisco_layers", json!({})),
        ("/cisco_layers/0/scanner", json!("other")),
        ("/cisco_layers/0/run/metadata", json!([])),
        ("/cisco_layers/0/run/finding_severities", json!(null)),
        ("/domain", json!("skill")),
        ("/domain/score", json!("high")),
        ("/domain/adapters/0/emitted", json!(1)),
        ("/security", json!([])),
        ("/security/findings/0", json!("finding")),
        ("/security/entity_type", json!(null)),
    ] {
        let mut request = good.clone();
        *request.pointer_mut(pointer).expect("pointer") = value;
        cases.push(request);
    }
    for args in cases {
        assert_eq!(dispatch(&args), Err(ERR_INVALID), "{args}");
    }
}

#[test]
fn instruction_report_preserves_every_python_claim_and_evidence_hash() {
    let vectors = [
        include_str!("../testdata/aibom_trust_claims/instruction_domain_vectors.json"),
        include_str!("../testdata/aibom_trust_claims/instruction_word_boundary_vectors.json"),
    ]
    .into_iter()
    .flat_map(|fixture| serde_json::from_str::<Vec<Value>>(fixture).expect("instruction vectors"));
    for row in vectors {
        let expected = &row["expected"];
        let domain = if let Some(adapters) = expected["adapters"].as_array() {
            json!({
                "domain": expected["domain"],
                "profile_id": expected["profile_id"],
                "profile_version": expected["profile_version"],
                "spec_id": expected["spec_id"],
                "spec_version": expected["spec_version"],
                "score": expected["score"],
                "adapters": adapters,
            })
        } else {
            Value::Null
        };
        let common = json!({
            "captured_at": "2026-12-01T12:00:00Z",
            "cisco_layers": [],
            "security": null,
        });
        let mut original = common.clone();
        original["domain"] = domain;
        let mut moved = common;
        moved["instruction"] = json!({
            "text": row["text"], "is_json_object": row["is_json_object"],
            "role": row["role"], "item_kind": row["item_kind"], "term_text": row["term_text"],
        });
        assert_eq!(
            dispatch_instruction(&moved).expect("native claims"),
            dispatch(&original).expect("existing claims"),
            "{}",
            row["case"]
        );
    }
}

#[test]
fn instruction_request_refuses_ambiguous_or_unbounded_inputs() {
    let mut request = json!({
        "captured_at": "2026-12-01T12:00:00Z",
        "instruction": {
            "text": "z".repeat(256 * 1024 + 1),
            "role": "agents_md",
            "item_kind": "agent",
            "is_json_object": false,
            "term_text": null,
        },
        "cisco_layers": [],
        "security": null,
    });
    assert_eq!(dispatch_instruction(&request).unwrap_err(), ERR_INVALID);
    request["instruction"]["text"] = json!("Purpose");
    assert!(dispatch_instruction(&request).is_ok());
    request["instruction"]["term_text"] = json!("scope");
    assert_eq!(dispatch_instruction(&request).unwrap_err(), ERR_INVALID);
    request["instruction"]["text"] = json!("\u{1c8a}scope");
    request["instruction"]["term_text"] = Value::Null;
    assert_eq!(dispatch_instruction(&request).unwrap_err(), ERR_INVALID);
    request["instruction"]["term_text"] = json!("\0scope");
    assert!(dispatch_instruction(&request).is_ok());
    request["domain"] = json!({});
    assert_eq!(dispatch_instruction(&request).unwrap_err(), ERR_INVALID);
}

#[test]
fn manifest_claims_match_legacy_resolution_layers_and_evidence_hashes() {
    let vectors: Vec<Value> = serde_json::from_str(include_str!(
        "../testdata/aibom_trust_claims/manifest_domain_vectors.json"
    ))
    .unwrap();
    let source = vector("mcp")["request"].clone();
    for (index, v) in vectors.iter().enumerate() {
        let former = json!({
            "captured_at": source["captured_at"],
            "domain": v["expected"],
            "cisco_layers": source["cisco_layers"],
            "security": source["security"],
        });
        let selected = json!({
            "captured_at": source["captured_at"],
            "manifest": v["facts"],
            "cisco_layers": source["cisco_layers"],
            "security": source["security"],
        });
        let mut expected = dispatch(&former).unwrap();
        expected["schema"] = json!("guard.aibom-mcp-manifest-claims-result.v1");
        assert_eq!(
            dispatch_mcp_manifest(&selected).unwrap(),
            expected,
            "vector {index}"
        );
    }
}

#[test]
fn manifest_claims_do_not_accept_untrusted_domains() {
    let request = json!({
        "captured_at":"2026-12-01T00:00:00Z",
        "manifest":{"parse_valid":true,"named":false,"endpoint":false,"shape":true},
        "cisco_layers":[],
        "security":null,
        "domain":null,
    });
    assert_eq!(dispatch_mcp_manifest(&request), Err(ERR_INVALID));
}
