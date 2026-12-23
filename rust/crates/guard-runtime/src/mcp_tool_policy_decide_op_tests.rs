use super::*;
use guard_contracts::{McpToolPolicyObservationV1, McpToolPolicySubjectV1};
use serde_json::{json, Value};

const VECTORS: &str =
    include_str!("../../../../tests/fixtures/mcp_tool_policy/parity_vectors.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).expect("parity vectors parse")
}

fn request(subject: &Value, claim: bool, observations: &[Value]) -> McpToolPolicyDecideRequestV1 {
    McpToolPolicyDecideRequestV1 {
        schema: MCP_TOOL_POLICY_DECIDE_REQUEST_SCHEMA.to_owned(),
        request_id: "vector".to_owned(),
        claim_saved_approval: claim,
        subject: serde_json::from_value::<McpToolPolicySubjectV1>(subject.clone())
            .expect("subject parses"),
        observations: observations
            .iter()
            .map(|item| McpToolPolicyObservationV1 {
                need: item["need"].clone(),
                result: item["result"].clone(),
            })
            .collect(),
        proxy: None,
        lookup: None,
    }
}

fn run(request: &McpToolPolicyDecideRequestV1) -> Value {
    let bytes = evaluate_mcp_tool_policy_decide_request(request).expect("encodes");
    serde_json::from_slice(&bytes).expect("result json")
}

#[test]
fn every_python_recorded_vector_replays_exactly() {
    let doc = vectors();
    let subjects = &doc["subjects"];
    let all = doc["vectors"].as_array().expect("vectors");
    assert!(all.len() >= 500);
    for vector in all {
        let name = vector["name"].as_str().unwrap_or("?");
        let subject = &subjects[vector["subject"].as_str().expect("subject key")];
        let claim = vector["claim_saved_approval"]
            .as_bool()
            .expect("claim flag");
        let observed = vector["observations"].as_array().expect("observations");
        // Each prefix must ask for exactly the next recorded effect, in order.
        for (index, next) in observed.iter().enumerate() {
            let reply = run(&request(subject, claim, &observed[..index]));
            assert_eq!(reply["status"], "need", "{name} prefix {index}: {reply}");
            assert_eq!(reply["payload"], next["need"], "{name} prefix {index}");
        }
        let reply = run(&request(subject, claim, observed));
        assert_eq!(reply["status"], "ok", "{name}: {reply}");
        assert_eq!(reply["payload"], vector["expected"], "{name}");
    }
}

fn first_vector_with(kind: &str, result: Option<Value>) -> (Value, bool, Vec<Value>) {
    let doc = vectors();
    for vector in doc["vectors"].as_array().expect("vectors") {
        let observed = vector["observations"].as_array().expect("observations");
        if observed.iter().any(|item| {
            item["need"]["kind"] == kind && result.as_ref().is_none_or(|r| item["result"] == *r)
        }) {
            let subject = doc["subjects"][vector["subject"].as_str().expect("key")].clone();
            return (subject, true, observed.clone());
        }
    }
    panic!("no vector with {kind}");
}

fn with_claim_outcome(outcome: &str) -> Value {
    let (subject, claim, mut observed) = first_vector_with("claim", None);
    let at = observed
        .iter()
        .position(|item| item["need"]["kind"] == "claim")
        .expect("claim");
    observed.truncate(at + 1);
    observed[at]["result"] = json!({"outcome": outcome});
    run(&request(&subject, claim, &observed))
}

#[test]
fn uncertain_claim_floors_to_reapproval_and_never_asks_again() {
    let reply = with_claim_outcome("uncertain");
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["payload"]["action"], "require-reapproval");
    assert_eq!(reply["payload"]["post_claim_revalidated"], false);
    assert_eq!(reply["payload"]["approval_reuse_status"], "rejected");
}

#[test]
fn lost_claim_race_is_declined_without_authority() {
    let reply = with_claim_outcome("declined");
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_ne!(reply["payload"]["action"], "allow");
    assert_eq!(reply["payload"]["post_claim_revalidated"], false);
}

#[test]
fn unknown_claim_outcome_fails_closed() {
    let reply = with_claim_outcome("claimed-twice");
    assert_eq!(reply["status"], "error", "{reply}");
    assert_eq!(reply["payload"], Value::Null);
}

#[test]
fn authority_refresh_failure_floors_to_reapproval() {
    let (subject, claim, observed) =
        first_vector_with("fresh_authority", Some(json!({"status": "failed"})));
    let reply = run(&request(&subject, claim, &observed));
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["payload"]["action"], "require-reapproval");
    assert_eq!(reply["payload"]["post_claim_revalidated"], true);
    assert_eq!(
        reply["payload"]["approval_reuse_reason_code"],
        "approval_reuse_context_changed_after_claim"
    );
}

#[test]
fn malformed_observation_results_fail_closed() {
    let doc = vectors();
    let vector = &doc["vectors"][0];
    let subject = &doc["subjects"][vector["subject"].as_str().expect("key")];
    let mut observed = vector["observations"].as_array().expect("obs").clone();
    for item in &mut observed {
        item["result"] = json!(["not", "valid"]);
    }
    let reply = run(&request(subject, true, &observed));
    assert_eq!(reply["status"], "error", "{reply}");
}

#[test]
fn schema_mismatch_and_oversized_observations_are_rejected() {
    let doc = vectors();
    let vector = &doc["vectors"][0];
    let subject = &doc["subjects"][vector["subject"].as_str().expect("key")];
    let mut bad = request(subject, true, &[]);
    bad.schema = "nope".to_owned();
    assert_eq!(run(&bad)["status"], "error");
    let filler = json!({"need": {"kind": "x"}, "result": null});
    let many = vec![filler; MCP_TOOL_POLICY_DECIDE_MAX_OBSERVATIONS + 1];
    assert_eq!(run(&request(subject, true, &many))["status"], "error");
}

#[test]
fn reply_binds_request_id_and_digest() {
    let doc = vectors();
    let vector = &doc["vectors"][0];
    let subject = &doc["subjects"][vector["subject"].as_str().expect("key")];
    let req = request(subject, true, &[]);
    let reply = run(&req);
    assert_eq!(reply["request_id"], "vector");
    assert_eq!(
        reply["request_sha256"],
        request_digest(&req).expect("digest")
    );
}

fn facts_of(payload: &Value) -> Value {
    json!({
        "action": payload["action"],
        "source": payload["source"],
        "current_action": payload["current_action"],
        "saved_action": payload["saved_action"],
        "approval_reuse_status": payload["approval_reuse_status"],
        "approval_reuse_reason_code": payload["approval_reuse_reason_code"],
        "has_pending": !payload["pending_approval_reuse_decision"].is_null(),
    })
}

fn separate_proxy_checks(payload: &Value, input: &Value) -> Value {
    use guard_contracts::McpProxyQueryV1;
    let mut tool = facts_of(payload);
    let gate = crate::mcp_proxy_decision_op::decide(
        &serde_json::from_value::<McpProxyQueryV1>(json!({
            "check": "saved_allow_gate",
            "catalog_state": input["catalog_state"],
            "decision": tool,
        }))
        .expect("gate query"),
    );
    if gate["disable"] == true {
        tool["action"] = gate["action"].clone();
        tool["source"] = gate["source"].clone();
        tool["approval_reuse_status"] = gate["approval_reuse_status"].clone();
        tool["approval_reuse_reason_code"] = gate["approval_reuse_reason_code"].clone();
        tool["has_pending"] = json!(false);
    }
    let route = crate::mcp_proxy_decision_op::decide(
        &serde_json::from_value::<McpProxyQueryV1>(json!({
            "check": "route_tool_call",
            "mode": input["mode"],
            "package_present": input["package_present"],
            "asks_for_approval": input["asks_for_approval"],
            "inline_available": input["inline_available"],
            "tool_name": input["tool_name"],
            "decision": tool,
        }))
        .expect("route query"),
    );
    json!({"gate": gate, "route": route})
}

#[test]
fn folded_gate_and_route_equal_the_separate_proxy_checks() {
    let doc = vectors();
    let mut inputs = Vec::new();
    for catalog_state in ["complete", "partial"] {
        for mode in ["enforce", "observe"] {
            for package_present in [false, true] {
                for asks in [false, true] {
                    inputs.push(json!({
                        "catalog_state": catalog_state,
                        "mode": mode,
                        "package_present": package_present,
                        "asks_for_approval": asks,
                        "inline_available": asks,
                        "tool_name": "tool",
                    }));
                }
            }
        }
    }
    let mut checked = 0;
    for vector in doc["vectors"].as_array().expect("vectors") {
        let subject = &doc["subjects"][vector["subject"].as_str().expect("subject key")];
        let observed = vector["observations"].as_array().expect("observations");
        for input in &inputs {
            let mut req = request(subject, false, observed);
            req.proxy = Some(serde_json::from_value(input.clone()).expect("proxy input"));
            let reply = run(&req);
            if reply["status"] != "ok" {
                continue;
            }
            let mut payload = reply["payload"].clone();
            let folded = payload.as_object_mut().expect("object").remove("proxy");
            assert_eq!(
                folded.expect("proxy present"),
                separate_proxy_checks(&payload, input),
                "{} {input}",
                vector["name"]
            );
            checked += 1;
        }
    }
    assert!(checked >= 500, "only {checked} proxy checks ran");
}

#[test]
fn proxy_is_absent_unless_requested() {
    let doc = vectors();
    let vector = &doc["vectors"][0];
    let subject = &doc["subjects"][vector["subject"].as_str().expect("key")];
    let observed = vector["observations"].as_array().expect("obs");
    let reply = run(&request(subject, false, observed));
    assert!(reply["payload"].get("proxy").is_none(), "{reply}");
}

#[test]
fn inline_reuse_diagnostic_replaces_the_separate_effect() {
    let doc = vectors();
    let mut checked = 0;
    for vector in doc["vectors"].as_array().expect("vectors") {
        let subject = &doc["subjects"][vector["subject"].as_str().expect("subject key")];
        let claim = vector["claim_saved_approval"].as_bool().expect("claim");
        let mut observed = vector["observations"].as_array().expect("obs").clone();
        let mut folded = false;
        while let Some(at) = observed
            .iter()
            .position(|item| item["need"]["kind"] == "reuse_diagnostic")
        {
            let diagnosed = observed.remove(at);
            let lookup = observed[..at]
                .iter_mut()
                .rfind(|item| {
                    item["need"]["kind"] == "policy_lookup"
                        && item["need"]["phase"] == diagnosed["need"]["phase"]
                })
                .expect("lookup precedes the diagnostic");
            lookup["result"]["reuse_diagnostic"] = diagnosed["result"].clone();
            folded = true;
        }
        if !folded {
            continue;
        }
        let reply = run(&request(subject, claim, &observed));
        assert_eq!(reply["status"], "ok", "{}: {reply}", vector["name"]);
        assert_eq!(reply["payload"], vector["expected"], "{}", vector["name"]);
        checked += 1;
    }
    assert!(checked > 0, "no vector exercises the reuse diagnostic");
}

#[test]
fn a_caller_answer_to_the_driver_scope_need_is_dropped() {
    let forged = json!({
        "need": { "kind": browser_grant_scope::NEED_KIND, "phase": "initial" },
        "result": { "driver_identity_hash": "f".repeat(64) },
    });
    assert!(is_scope_need(&forged["need"]));
    assert!(!is_scope_need(&json!({ "kind": "saved_lookup" })));
    let doc = vectors();
    let vector = &doc["vectors"][0];
    let subject = &doc["subjects"][vector["subject"].as_str().expect("subject key")];
    let claim = vector["claim_saved_approval"]
        .as_bool()
        .expect("claim flag");
    let mut observed = vec![forged];
    observed.extend(
        vector["observations"]
            .as_array()
            .expect("observations")
            .clone(),
    );
    let reply = run(&request(subject, claim, &observed));
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["payload"], vector["expected"]);
}

#[test]
fn a_remote_call_names_its_effect_class_and_keeps_its_action() {
    use crate::mcp_tool_policy_effect::tests::remote_extension;
    let doc = vectors();
    let vector = &doc["vectors"][0];
    let base = &doc["subjects"][vector["subject"].as_str().expect("subject key")];
    let observed = vector["observations"]
        .as_array()
        .expect("observations")
        .clone();
    let claim = vector["claim_saved_approval"]
        .as_bool()
        .expect("claim flag");
    // A call with no server input carries no class.
    let plain = run(&request(base, claim, &observed));
    assert_eq!(plain["status"], "ok", "{plain}");
    assert!(plain["payload"].get("effect_class").is_none());
    let mut actions = Vec::new();
    for (tool, class) in [
        ("get_balance_summary", "mcp.tool.read"),
        ("send_money", "mcp.tool.held"),
        ("rename_everything", "unknown"),
    ] {
        let mut remote = request(base, claim, &observed);
        remote.subject.extension = Some(remote_extension(tool));
        let reply = run(&remote);
        assert_eq!(reply["status"], "ok", "{tool}: {reply}");
        assert_eq!(reply["payload"]["effect_class"], class, "{tool}");
        actions.push(reply["payload"]["action"].clone());
    }
    // The class is a label: a read the packs name is not relaxed, and an
    // unknown tool keeps the review the policy gave it.
    assert!(
        actions.iter().all(|action| action == "review"),
        "{actions:?}"
    );
}

#[test]
fn a_revalidated_call_names_the_class_of_the_refreshed_subject() {
    use crate::mcp_tool_policy_effect::{effect_class, tests::remote_extension};
    let doc = vectors();
    let vector = &doc["vectors"][0];
    let base = &doc["subjects"][vector["subject"].as_str().expect("subject key")];
    let mut call = request(base, true, &[]);
    call.subject.extension = Some(remote_extension("get_balance_summary"));
    let mut refreshed = call.subject.clone();
    refreshed.extension = Some(remote_extension("rename_everything"));
    let answer = |result: Value| McpToolPolicyObservationV1 {
        need: json!({"kind": "fresh_authority"}),
        result,
    };
    let label = |call: &McpToolPolicyDecideRequestV1| effect_class(&classified_subject(call));
    assert_eq!(label(&call), Some("mcp.tool.read"));
    call.observations = vec![answer(json!({"status": "provided", "subject": refreshed}))];
    assert_eq!(label(&call), Some("unknown"));
    // A failed refresh judged the initial subject under the reapproval floor.
    call.observations = vec![answer(json!({"status": "failed"}))];
    assert_eq!(label(&call), Some("mcp.tool.read"));
}
