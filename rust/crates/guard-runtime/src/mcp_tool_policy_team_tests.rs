use guard_contracts::{BrowserMcpArtifactV1, McpToolArgumentsV1};
use serde_json::json;

use super::*;
use crate::mcp_tool_policy_flow::PassMemo;

fn subject(tool: &str, arguments: Value, version: &str) -> McpToolPolicySubjectV1 {
    let metadata = json!({
        "server_name": "playwright",
        "mcp_server_identity": {
            "identity_hash": "server-identity-example",
            "package_name": "@playwright/mcp",
            "package_version": version,
        },
        "mcp_tool_identity": {"schema_hash": "schema-text-example"},
    });
    McpToolPolicySubjectV1 {
        config: Map::new(),
        workspace: None,
        artifact: BrowserMcpArtifactV1 {
            name: "playwright".to_owned(),
            command: Some(tool.to_owned()),
            metadata: metadata.as_object().cloned().unwrap(),
        },
        artifact_type: "mcp_tool".to_owned(),
        artifact_id: format!("codex:project:playwright:{tool}"),
        harness: "codex".to_owned(),
        publisher: None,
        artifact_hash: "exact-hash".to_owned(),
        arguments: McpToolArgumentsV1::Mapping {
            entries: arguments
                .as_object()
                .cloned()
                .unwrap()
                .into_iter()
                .collect(),
        },
        extension: None,
        noise_session: None,
    }
}

fn opens(version: &str) -> McpToolPolicySubjectV1 {
    let arguments = json!({"url": "https://docs.example.com/start"});
    subject("browser_navigate", arguments, version)
}

fn current(action: GuardAction) -> Current {
    Current {
        action,
        source: "policy".to_owned(),
        signals: Vec::new(),
        summary: "opens a page".to_owned(),
        risk_categories: Vec::new(),
    }
}

fn judged(
    policy: BrowserTeamPolicy,
    call: &McpToolPolicySubjectV1,
    judge: impl Fn(&Ctx, Option<&BrowserAutomationIntentV1>) -> Option<Current>,
) -> Option<Current> {
    let team = Team {
        policy,
        relayed: false,
    };
    let memo = PassMemo::new(call).with_team(team);
    let ctx = Ctx {
        observations: &[],
        lookup: None,
        memo: Some(&memo),
        catalog: None,
        provider_store: None,
        page_url: None,
        page_script_hashes: &[],
    };
    let intent = crate::mcp_tool_policy_grants::browser_intent(call).expect("normalizes");
    judge(&ctx, intent.as_ref())
}

fn refusal_of(policy: BrowserTeamPolicy, call: &McpToolPolicySubjectV1) -> Option<Current> {
    judged(policy, call, |ctx, intent| {
        refused(ctx, call, intent, &current(GuardAction::Allow))
    })
}

#[test]
fn a_refusal_is_a_block_from_the_settings() {
    let policy = BrowserTeamPolicy {
        blocked_sites: vec!["example.com".to_owned()],
        ..BrowserTeamPolicy::default()
    };
    let held = refusal_of(policy, &opens("0.0.41")).expect("refused");
    assert_eq!(held.action, GuardAction::Block);
    assert_eq!(held.source, SOURCE);
    assert_eq!(held.summary, crate::browser_team_policy::BLOCKED_SITE.1);
    let unset = refusal_of(BrowserTeamPolicy::default(), &opens("0.0.41"));
    assert!(unset.is_none());
}

#[test]
fn the_launch_version_decides_what_is_pinned() {
    for (version, refused) in [("0.0.41", false), ("latest", true), ("^0.0.41", true)] {
        let policy = BrowserTeamPolicy {
            pinned_only: true,
            ..BrowserTeamPolicy::default()
        };
        let held = refusal_of(policy, &opens(version));
        assert_eq!(held.is_some(), refused, "{version}");
    }
}

#[test]
fn a_high_stakes_step_is_raised_and_nothing_stronger_is_lowered() {
    let pays = json!({"element": "Pay now", "ref": "e1"});
    let call = subject("browser_click", pays, "0.0.41");
    for (action, expected) in [
        (GuardAction::Allow, GuardAction::RequireReapproval),
        (GuardAction::Review, GuardAction::RequireReapproval),
        (GuardAction::Block, GuardAction::Block),
    ] {
        let policy = BrowserTeamPolicy {
            high_stakes_ask: true,
            ..BrowserTeamPolicy::default()
        };
        let asked = judged(policy, &call, |ctx, intent| {
            Some(always_ask(ctx, &call, intent, current(action)))
        });
        assert_eq!(asked.unwrap().action, expected);
    }
}

#[test]
fn a_call_no_policy_was_read_for_is_left_alone() {
    let call = opens("latest");
    let memo = PassMemo::new(&call);
    let ctx = Ctx {
        observations: &[],
        lookup: None,
        memo: Some(&memo),
        catalog: None,
        provider_store: None,
        page_url: None,
        page_script_hashes: &[],
    };
    let intent = crate::mcp_tool_policy_grants::browser_intent(&call).expect("normalizes");
    assert!(refused(&ctx, &call, intent.as_ref(), &current(GuardAction::Allow)).is_none());
}
