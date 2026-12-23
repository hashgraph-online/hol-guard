//! GSB-T088: the Rust code-host policy answers every request vector the
//! full-task gateway's Python policy answers, the same way. The vectors are
//! exported by `ci/gauntlet/code_host_conformance.py` from the gateway's
//! own tests.

use guard_egress_broker::code_host::{decide, drops_header, Scope};
use serde_json::Value;

const FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../tests/fixtures/code_host_conformance.json"
));

fn scope(state: &Value) -> Scope {
    let mut scope = Scope::default();
    let owner = state["owner"].as_str().expect("owner");
    scope.add_owner(owner);
    for (name, node) in state["repos"].as_object().expect("repos") {
        scope.add(owner, name, node.as_str());
    }
    scope
}

#[test]
fn every_gateway_vector_gets_the_gateways_answer() {
    let fixture: Value = serde_json::from_str(FIXTURE).expect("fixture");
    let vectors = fixture["vectors"].as_array().expect("vectors");
    assert!(vectors.len() > 100, "the fixture lost its vectors");
    let mut mismatches = Vec::new();
    for (index, vector) in vectors.iter().enumerate() {
        let text = |key: &str| vector[key].as_str().expect(key);
        let decision = decide(
            &scope(&vector["scope"]),
            text("host"),
            text("method"),
            text("path"),
            text("body").as_bytes(),
        );
        let body = decision
            .body
            .as_deref()
            .map(|body| serde_json::from_slice::<Value>(body).expect("forwarded body"));
        let got = serde_json::json!({
            "allow": decision.allow,
            "reason": decision.reason,
            "graphql_op": decision.graphql_op,
            "body": body,
        });
        if got != vector["expect"] {
            mismatches.push(format!(
                "#{index} {} {} {}: expected {}, got {got}",
                text("method"),
                text("host"),
                text("path"),
                vector["expect"]
            ));
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn every_gateway_header_is_dropped_or_kept_the_same_way() {
    let fixture: Value = serde_json::from_str(FIXTURE).expect("fixture");
    for header in fixture["headers"].as_array().expect("headers") {
        let name = header["name"].as_str().expect("name");
        assert_eq!(
            drops_header(name),
            header["drop"].as_bool().unwrap(),
            "{name}"
        );
    }
}
