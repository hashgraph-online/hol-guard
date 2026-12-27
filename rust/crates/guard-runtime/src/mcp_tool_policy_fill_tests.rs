use guard_contracts::{BrowserMcpArtifactV1, McpToolArgumentsV1};
use serde_json::Map;

use super::*;
use crate::browser_secrets::Entry;
use crate::mcp_tool_policy_flow::PassMemo;

fn subject(id: &str) -> McpToolPolicySubjectV1 {
    McpToolPolicySubjectV1 {
        config: Map::new(),
        workspace: None,
        artifact: BrowserMcpArtifactV1 {
            name: "playwright".to_owned(),
            command: Some("browser_type".to_owned()),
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

fn steer(
    fill: Option<&Fill>,
    decided: &McpToolPolicySubjectV1,
    asked: &McpToolPolicySubjectV1,
    action: GuardAction,
) -> Current {
    let memo = PassMemo::new(decided).with_fill(fill);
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
        summary: "types on the page".to_owned(),
        risk_categories: vec!["browser_typed_secret".to_owned()],
    };
    ask_first(&ctx, asked, keep_quiet(&ctx, asked, current))
}

fn first() -> Fill {
    Fill::First {
        secrets: vec![Entry {
            name: "shop-login".to_owned(),
            site: "https://shop.example.test".to_owned(),
            approved: false,
            sign_in: false,
            typed_at: Vec::new(),
            added_at: "2026-12-01T00:00:00Z".to_owned(),
        }],
    }
}

#[test]
fn a_first_use_asks_even_where_typing_is_already_allowed() {
    let call = subject("codex:project:playwright:browser_type");
    for action in [GuardAction::Allow, GuardAction::Warn] {
        let asked = steer(Some(&first()), &call, &call, action);
        assert_eq!(asked.action, GuardAction::Review);
        assert_eq!(asked.summary, FIRST_USE);
    }
    for action in [GuardAction::Review, GuardAction::Block] {
        let kept = steer(Some(&first()), &call, &call, action);
        assert_eq!((kept.action, kept.source.as_str()), (action, "policy"));
    }
}

#[test]
fn an_approved_secret_is_typed_quietly_and_never_past_a_block() {
    let call = subject("codex:project:playwright:browser_type");
    let bound = Fill::Bound { quiet: true };
    let quiet = steer(Some(&bound), &call, &call, GuardAction::Review);
    assert_eq!(
        (quiet.action, quiet.summary.as_str()),
        (GuardAction::Allow, BOUND)
    );
    let blocked = steer(Some(&bound), &call, &call, GuardAction::Block);
    assert_eq!(blocked.action, GuardAction::Block);
    // Other text or a submit in the same call is judged as any typing is.
    let more = Fill::Bound { quiet: false };
    let asked = steer(Some(&more), &call, &call, GuardAction::Review);
    assert_eq!(asked.action, GuardAction::Review);
}

#[test]
fn a_fill_steers_only_the_call_it_was_read_from() {
    let call = subject("codex:project:playwright:browser_type");
    let other = subject("codex:project:playwright:browser_click");
    let bound = Fill::Bound { quiet: true };
    let kept = steer(Some(&bound), &call, &other, GuardAction::Review);
    assert_eq!(kept.action, GuardAction::Review);
    let plain = steer(None, &call, &call, GuardAction::Review);
    assert_eq!(plain.action, GuardAction::Review);
}
