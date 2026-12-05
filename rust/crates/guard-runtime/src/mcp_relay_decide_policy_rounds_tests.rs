//! How many rounds one relayed browser call takes before its pass settles.

use guard_contracts::{
    BrowserMcpArtifactV1, McpToolArgumentsV1, McpToolPolicyObservationV1, McpToolPolicySubjectV1,
};
use serde_json::{json, Map, Value};

use crate::mcp_tool_policy_flow::{evaluate_pass, Ctx, Pass, Phase, Stop};

fn navigate(session: Option<&str>) -> McpToolPolicySubjectV1 {
    let metadata = json!({
        "server_name": "playwright",
        "mcp_server_identity": {"identity_hash": "server-identity-example"},
        "mcp_tool_identity": {"schema_hash": "schema-text-example"},
    });
    let arguments: Map<String, Value> =
        json!({"url": "https://docs.example.test/guide/getting-started"})
            .as_object()
            .cloned()
            .unwrap();
    McpToolPolicySubjectV1 {
        config: Map::new(),
        workspace: None,
        artifact: BrowserMcpArtifactV1 {
            name: "playwright".to_owned(),
            command: Some("browser_navigate".to_owned()),
            metadata: metadata.as_object().cloned().unwrap(),
        },
        artifact_type: "mcp_tool".to_owned(),
        artifact_id: "codex:project:playwright:browser_navigate".to_owned(),
        harness: "codex".to_owned(),
        publisher: None,
        artifact_hash: "exact-hash".to_owned(),
        arguments: McpToolArgumentsV1::Mapping {
            entries: arguments.into_iter().collect(),
        },
        extension: None,
        noise_session: session.map(str::to_owned),
    }
}

/// Rounds until the pass settles when every saved lookup misses and the driver ledger knows the
/// driver, so every site-grant selector is tried.
fn rounds(subject: &McpToolPolicySubjectV1) -> usize {
    let home = tempfile::tempdir().expect("home");
    let mut observations: Vec<McpToolPolicyObservationV1> = Vec::new();
    for round in 1..=64 {
        let ctx = Ctx {
            observations: &observations,
            lookup: None,
            memo: None,
            catalog: None,
            provider_store: None,
            page_url: None,
            page_script_hashes: &[],
        };
        match evaluate_pass(&ctx, subject, Phase::Initial, false) {
            Ok(Pass::Final(_)) => return round,
            Ok(Pass::Claimed { .. }) => panic!("nothing was claimed"),
            Err(Stop::Fail(code)) => panic!("the pass failed: {code}"),
            Err(Stop::Need(need)) => {
                // No command extension covers the tool, so its decision is empty.
                let none = (need["kind"] == "extension_decision").then_some(Value::Null);
                let result = none
                    .or_else(|| crate::browser_grant_scope::answer(None, Some(home.path()), &need))
                    .or_else(|| {
                        crate::relay_session_handoff::answer(None, Some(home.path()), &need)
                    })
                    .map(Ok)
                    .unwrap_or_else(|| super::empty_store_answer(&need))
                    .unwrap_or_else(|_| panic!("no answer for {need}"));
                observations.push(McpToolPolicyObservationV1 { need, result });
            }
        }
    }
    panic!("the pass never settled");
}

#[test]
fn a_browser_call_in_a_session_settles_within_the_round_bound() {
    let without = rounds(&navigate(None));
    let within = rounds(&navigate(Some(&"a".repeat(32))));
    eprintln!("rounds without a session {without}, within one {within}");
    // The session-site grant is one more lookup, the hook identity's site grants are one more
    // again, and the hook's session handoff is one more; the call still settles within the bound.
    assert_eq!(within, without + 3);
    assert!(within <= super::MAX_POLICY_ROUNDS);
}
