use guard_contracts::{BrowserMcpArtifactV1, McpToolPolicyObservationV1};
use serde_json::json;

use super::*;
use crate::browser_site_deny::call_deny_selectors;
use crate::mcp_tool_policy_flow::Stop;

const PAGE: &str = "https://shop.example.test/cart";

fn batch(server: &str, actions: Value) -> McpToolPolicySubjectV1 {
    let metadata = json!({
        "server_name": server,
        "mcp_tool_identity": {"tool_name": "browser_batch", "schema_hash": "schema-example"},
    });
    McpToolPolicySubjectV1 {
        config: Default::default(),
        workspace: None,
        artifact: BrowserMcpArtifactV1 {
            name: format!("{server}:browser_batch"),
            command: Some("browser_batch".to_owned()),
            metadata: metadata.as_object().cloned().unwrap(),
        },
        artifact_type: "mcp_tool".to_owned(),
        artifact_id: "codex:project:batch".to_owned(),
        harness: "codex".to_owned(),
        publisher: None,
        artifact_hash: "exact-hash".to_owned(),
        arguments: McpToolArgumentsV1::Mapping {
            entries: vec![("actions".to_owned(), actions)],
        },
        extension: None,
        noise_session: None,
    }
}

fn open(url: &str) -> Value {
    json!({"name": "navigate", "input": {"url": url}})
}

/// What the batch meets when each of `rows` is what the store holds for one deny selector.
fn refusal(call: &McpToolPolicySubjectV1, rows: &[(String, Value)]) -> Flow<Option<Current>> {
    let observations: Vec<_> = rows
        .iter()
        .map(|(selector, row)| McpToolPolicyObservationV1 {
            need: json!({
                "kind": "grant_lookup",
                "phase": "initial",
                "harness": "codex",
                "selector": selector,
            }),
            result: json!({ "decision": row }),
        })
        .collect();
    let ctx = Ctx {
        observations: &observations,
        lookup: None,
        memo: None,
        catalog: None,
        provider_store: None,
        page_url: None,
        page_script_hashes: &[],
    };
    let current = Current {
        action: GuardAction::Allow,
        source: "policy".to_owned(),
        signals: Vec::new(),
        summary: "runs a batch".to_owned(),
        risk_categories: Vec::new(),
    };
    refused(&ctx, Phase::Initial, call, &current)
}

fn rows(row: Value) -> Vec<(String, Value)> {
    call_deny_selectors(Some("https://shop.example.test"), Some(PAGE))
        .into_iter()
        .map(|selector| (selector, row.clone()))
        .collect()
}

#[test]
fn a_blocked_site_in_any_step_refuses_the_batch() {
    let read = json!({"name": "read_page", "input": {}});
    let blocked = rows(json!({"action": "block", "source": "approval-gate"}));
    assert!(!blocked.is_empty());
    for server in ["Claude_Browser", "claude-in-chrome"] {
        let nested = json!({"name": "browser_batch", "input": {"actions": [open(PAGE)]}});
        for actions in [json!([read, open(PAGE)]), json!([read, nested])] {
            let held = refusal(&batch(server, actions), &blocked);
            let held = held.ok().flatten().expect("refused");
            assert_eq!(held.action, GuardAction::Block, "{server}");
        }
        let quiet = refusal(
            &batch(server, json!([read, open(PAGE)])),
            &rows(Value::Null),
        );
        assert!(matches!(quiet, Ok(None)), "{server}");
        // Every step's site is looked up, so one the store was not asked about is asked for.
        let unknown = refusal(&batch(server, json!([open(PAGE)])), &[]);
        assert!(matches!(unknown, Err(Stop::Need(_))), "{server}");
    }
}

#[test]
fn a_batch_with_a_step_nobody_read_is_refused() {
    let read = json!({"name": "read_page", "input": {}});
    let mut long = vec![read; guard_command::browser_batch::MAX_PARTS];
    long.push(open(PAGE));
    for actions in [json!(long), json!([{"name": "find", "then": "upload"}])] {
        // It is refused before any site is looked up.
        let held = refusal(&batch("Claude_Browser", actions), &[]);
        let held = held.ok().flatten().expect("refused");
        assert_eq!(held.action, GuardAction::Block);
        assert_eq!(held.summary, UNREAD_BATCH);
    }
}

#[test]
fn a_call_that_is_no_batch_has_no_steps() {
    assert!(steps(&batch("playwright", json!([open(PAGE)]))).is_empty());
}
