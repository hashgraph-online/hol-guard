use guard_contracts::{BrowserMcpArtifactV1, McpToolArgumentsV1};
use serde_json::{json, Map};

use super::*;
use crate::mcp_tool_policy_flow::PassMemo;

fn subject(id: &str) -> McpToolPolicySubjectV1 {
    McpToolPolicySubjectV1 {
        config: Map::new(),
        workspace: None,
        artifact: BrowserMcpArtifactV1 {
            name: "playwright".to_owned(),
            command: Some("browser_click".to_owned()),
            metadata: Map::new(),
        },
        artifact_type: "mcp_tool".to_owned(),
        artifact_id: id.to_owned(),
        harness: "codex".to_owned(),
        publisher: None,
        artifact_hash: "exact-hash".to_owned(),
        arguments: McpToolArgumentsV1::Mapping {
            entries: Vec::new(),
        },
        extension: None,
        noise_session: None,
    }
}

fn intent(kind: &str, flags: Value) -> BrowserAutomationIntentV1 {
    serde_json::from_value(json!({
        "version": 1, "intent": kind, "operation": "click",
        "target_url": "https://shop.example.test/", "target_origin": "https://shop.example.test",
        "target_domain": "shop.example.test", "target_path_prefix": "/", "method": "interact",
        "profile_mode": "isolated", "mcp_server_name": "playwright",
        "mcp_server_identity_hash": null, "mcp_tool_name": "browser_click",
        "mcp_tool_identity_hash": null, "mcp_schema_hash": null,
        "sensitive_surface_flags": flags, "volatile_fields_dropped": [],
    }))
    .unwrap()
}

/// What Guard says to `asked` when the clean state was read for `call`. A memo covers only the very
/// call it was made for, so both are the same reference where the call is the same.
fn steer(
    clean: bool,
    call: &McpToolPolicySubjectV1,
    asked: &McpToolPolicySubjectV1,
    intent: Option<&BrowserAutomationIntentV1>,
    action: GuardAction,
    risks: &[&str],
) -> GuardAction {
    let memo = PassMemo::new(call).with_clean(clean);
    let ctx = Ctx {
        observations: &[],
        lookup: None,
        memo: Some(&memo),
        catalog: None,
        provider_store: None,
        page_url: None,
        page_script_hashes: &[],
    };
    let current = Current {
        action,
        source: "policy".to_owned(),
        signals: Vec::new(),
        summary: "clicks on the page".to_owned(),
        risk_categories: risks.iter().map(|risk| (*risk).to_owned()).collect(),
    };
    keep_quiet(&ctx, asked, intent, current).action
}

#[test]
fn an_ordinary_click_in_a_clean_session_is_quiet_and_never_past_a_block() {
    let call = subject("codex:project:playwright:browser_click");
    let click = intent("browser.interact", json!([]));
    let judged = |clean, action| steer(clean, &call, &call, Some(&click), action, &[ORDINARY]);
    assert_eq!(judged(true, GuardAction::Review), GuardAction::Allow);
    assert_eq!(judged(true, GuardAction::Block), GuardAction::Block);
    assert_eq!(judged(false, GuardAction::Review), GuardAction::Review);
}

#[test]
fn a_clean_session_covers_no_other_call_and_no_strict_step() {
    let call = subject("codex:project:playwright:browser_click");
    let other = subject("codex:project:playwright:browser_type");
    let click = intent("browser.interact", json!([]));
    let review = |asked, intent, risks: &[&str]| {
        steer(true, &call, asked, intent, GuardAction::Review, risks) == GuardAction::Review
    };
    assert!(review(&other, Some(&click), &[ORDINARY]), "another call");
    assert!(review(&call, None, &[ORDINARY]), "no page is known");
    for risk in [
        "browser_high_stakes_step",
        "browser_typed_secret",
        "browser_shared_profile",
        "browser_text_leaving",
    ] {
        assert!(review(&call, Some(&click), &[ORDINARY, risk]), "{risk}");
    }
    let upload = intent("browser.transfer", json!([]));
    assert!(
        review(&call, Some(&upload), &["browser_transfer"]),
        "upload"
    );
}
