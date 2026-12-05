//! A URL-less browser call is looked up on its page's site, then under the plain key an allow saved
//! while no page was known carries.

use guard_contracts::{
    BrowserAutomationIntentV1, BrowserMcpArtifactV1, McpToolPolicyObservationV1,
    McpToolPolicySubjectV1,
};
use serde_json::{json, Value};

use super::super::{Ctx, Phase, Stop};
use super::saved_evidence;

const VECTORS: &str =
    include_str!("../../../../tests/fixtures/mcp_tool_policy/parity_vectors.json");
const PAGE: &str = "https://docs.example.test/guide/article";

fn subject() -> McpToolPolicySubjectV1 {
    let doc: Value = serde_json::from_str(VECTORS).expect("parity vectors parse");
    let first = doc["subjects"]
        .as_object()
        .and_then(|all| all.values().next());
    serde_json::from_value(first.expect("a subject").clone()).expect("subject parses")
}

fn tabs_list() -> BrowserAutomationIntentV1 {
    let artifact = BrowserMcpArtifactV1 {
        name: "playwright".to_owned(),
        command: Some("browser_tabs".to_owned()),
        metadata: json!({
            "server_name": "playwright",
            "mcp_server_identity": {"identity_hash": "server"},
            "mcp_tool_identity": {"schema_hash": "schema", "identity_hash": "tool"},
        })
        .as_object()
        .cloned()
        .unwrap(),
    };
    let args = json!({"action": "list"}).as_object().cloned().unwrap();
    let filed = crate::mcp_proxy_projection::browser_intent(artifact, &args).expect("filed");
    serde_json::from_value(filed).expect("intent")
}

/// The lookup context the next asked `policy_lookup` names.
fn asked(page_url: Option<&str>, observations: &[McpToolPolicyObservationV1]) -> Option<Value> {
    let ctx = Ctx {
        observations,
        lookup: None,
        memo: None,
        catalog: None,
        provider_store: None,
        page_url,
        page_script_hashes: &[],
    };
    let mut subject = subject();
    subject.arguments = guard_contracts::McpToolArgumentsV1::Mapping {
        entries: vec![("action".to_owned(), json!("list"))],
    };
    match saved_evidence(&ctx, Phase::Initial, &subject, Some(&tabs_list())) {
        Err(Stop::Need(need)) => Some(need),
        Ok(_) => None,
        Err(Stop::Fail(code)) => panic!("{code}"),
    }
}

fn miss(need: Value) -> McpToolPolicyObservationV1 {
    McpToolPolicyObservationV1 {
        need,
        result: json!({
            "decision": null,
            "ignored_local_integrity": false,
            "reuse_diagnostic": {"reason": null},
        }),
    }
}

#[test]
fn a_page_miss_falls_back_to_the_key_saved_without_a_page() {
    let paged = asked(Some(PAGE), &[]).expect("paged lookup");
    let plain = asked(None, &[]).expect("plain lookup");
    let (paged_key, plain_key) = (
        &paged["runtime_exact_match_context"],
        &plain["runtime_exact_match_context"],
    );
    assert!(paged_key.is_string() && plain_key.is_string());
    assert_ne!(paged_key, plain_key);
    let fallback = asked(Some(PAGE), &[miss(paged.clone())]).expect("fallback lookup");
    assert_eq!(fallback["runtime_exact_match_context"], *plain_key);
    assert_eq!(asked(Some(PAGE), &[miss(paged), miss(plain.clone())]), None);
    assert_eq!(asked(None, &[miss(plain)]), None);
}

#[test]
fn a_page_row_refused_on_integrity_is_not_a_miss() {
    let paged = asked(Some(PAGE), &[]).expect("paged lookup");
    let refused = McpToolPolicyObservationV1 {
        need: paged,
        result: json!({"decision": null, "ignored_local_integrity": true}),
    };
    // No plain-key lookup follows: the refused site row's reapproval stands.
    assert_eq!(asked(Some(PAGE), &[refused]), None);
}
