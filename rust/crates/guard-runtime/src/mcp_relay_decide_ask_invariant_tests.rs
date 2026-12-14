//! BP-T076: the bounded grant a browser review offers rides beside the card's
//! own choices. Whatever grant targets the call earns, `session-site`
//! included, the review keeps Allow once and Always allow; a call on Guard's
//! own approval center is a block and offers neither.

use super::*;
use crate::guard_store_approval_read_scope::scope_contract;
use crate::mcp_tool_policy_decision::Current;

fn browser_decision(action: GuardAction, risks: &[&str]) -> Decision {
    Decision::plain(Current {
        action,
        source: "approval-gate".to_owned(),
        signals: vec!["Clicks a page element.".to_owned()],
        summary: "browser interaction".to_owned(),
        risk_categories: risks.iter().map(|risk| (*risk).to_owned()).collect(),
    })
}

/// A driver- and site-named click, with or without a live session.
fn browser_click(session: bool, extra: Value) -> Value {
    let mut filed = json!({
        "version": 1,
        "intent": "browser.interact",
        "operation": "click",
        "target_origin": "https://example.test",
        "target_domain": "example.test",
        "mcp_server_name": "browser",
        "mcp_server_identity_hash": "a".repeat(64),
        "driver_identity_hash": "d".repeat(64),
    });
    if session {
        filed["session_ref_digest"] = json!("5".repeat(64));
    }
    for (key, value) in extra.as_object().expect("extra") {
        filed[key] = value.clone();
    }
    filed
}

/// A context token like the one a relayed call's identity is hashed to.
fn context_token() -> String {
    crate::context_digest::build_context_token_fields(
        &json!({"server": "browser", "tool": "browser_click"}),
        &json!({"arguments": {"ref": "e12"}}),
        &json!([]),
        &json!({}),
        "",
        |out| {
            out.extend_from_slice(b"{}");
            Ok(())
        },
    )
    .expect("token")
}

/// The queued row as the approval center reads it back: the review item with
/// the grant hint attached, then its scope contract.
fn queued(
    decision: &Decision,
    policy_action: &str,
    intent: Value,
) -> (Option<Value>, Map<String, Value>) {
    queued_with_hash(decision, policy_action, intent, &context_token())
}

fn queued_with_hash(
    decision: &Decision,
    policy_action: &str,
    intent: Value,
    artifact_hash: &str,
) -> (Option<Value>, Map<String, Value>) {
    let mut row = review_item(
        &artifact(),
        artifact_hash,
        &decision.signals,
        &projection(Some(intent)),
        policy_action,
        decision,
    );
    let hint = temporary_mcp_approval(&row);
    if let Some(hint) = &hint {
        row.insert("temporary_mcp_approval".to_owned(), hint.clone());
    }
    let contract = scope_contract(&row, Some("/work"), None).expect("contract");
    (hint, contract)
}

fn assert_both_choices(contract: &Map<String, Value>, case: &str) {
    let scopes = contract["allowed_scopes_by_action"]["allow"]
        .as_array()
        .expect("allow scopes");
    assert!(scopes.contains(&json!("artifact")), "{case}: {contract:?}");
    assert_eq!(
        contract["recommended_scope_by_action"]["allow"],
        json!("artifact"),
        "{case}"
    );
    assert_eq!(
        contract["exact_action_persistence_eligible"],
        json!(true),
        "{case}: {contract:?}"
    );
    let restrictions = contract["scope_restrictions"]
        .as_array()
        .expect("restrictions");
    assert!(
        !restrictions.contains(&json!("current_action_not_overridable")),
        "{case}"
    );
}

#[test]
fn every_grant_target_leaves_allow_once_and_always_allow_on_the_card() {
    let routine = ["browser_interaction"];
    let shared = ["browser_interaction", "browser_shared_profile"];
    let password = json!({"element": {"is_password": true}});
    let cases: [(&str, &[&str], Value, Value); 5] = [
        (
            "routine with a session",
            &routine,
            browser_click(true, json!({})),
            json!([
                "exact",
                "category",
                "server",
                "session-site",
                "site-category",
                "site"
            ]),
        ),
        (
            "routine without a session",
            &routine,
            browser_click(false, json!({})),
            json!(["exact", "category", "server", "site-category", "site"]),
        ),
        (
            "routine on a sensitive surface",
            &routine,
            browser_click(true, password.clone()),
            json!(["exact", "category", "server"]),
        ),
        (
            "shared profile with a session",
            &shared,
            browser_click(true, json!({})),
            json!(["session-site"]),
        ),
        (
            "shared profile on a sensitive surface",
            &shared,
            browser_click(true, password),
            Value::Null,
        ),
    ];
    for (case, risks, intent, targets) in cases {
        for action in [GuardAction::RequireReapproval, GuardAction::Review] {
            let decision = browser_decision(action, risks);
            let (hint, contract) = queued(&decision, action.as_str(), intent.clone());
            let offered = hint.map_or(Value::Null, |hint| hint["allowed_targets"].clone());
            assert_eq!(offered, targets, "{case}");
            assert_both_choices(&contract, case);
        }
    }
}

#[test]
fn a_relayed_call_names_its_context_token_as_the_exact_version() {
    let decision = browser_decision(GuardAction::RequireReapproval, &["browser_interaction"]);
    let token = context_token();
    let row = review_item(
        &artifact(),
        &token,
        &decision.signals,
        &projection(Some(browser_click(true, json!({})))),
        "require-reapproval",
        &decision,
    );
    assert_eq!(
        row["action_envelope_json"],
        json!({"exact_context_token": token, "exact_identity_kind": "tool-target"})
    );
    // A hash that is not a context token binds no exact version: the call is
    // offered once only, never an Always allow that could not be honored.
    let (_, contract) = queued_with_hash(
        &decision,
        "require-reapproval",
        browser_click(true, json!({})),
        "sha256:not-a-token",
    );
    assert_eq!(contract["exact_action_persistence_eligible"], json!(false));
}

#[test]
fn a_call_on_the_approval_center_is_a_block_with_no_choice_to_offer() {
    let risks = ["browser_interaction", "browser_guard_origin"];
    let decision = browser_decision(GuardAction::Block, &risks);
    let (hint, contract) = queued(&decision, "block", browser_click(true, json!({})));
    assert_eq!(hint, None);
    assert_eq!(contract["allowed_scopes_by_action"]["allow"], json!([]));
    assert_eq!(
        contract["recommended_scope_by_action"]["allow"],
        Value::Null
    );
    assert_eq!(contract["exact_action_persistence_eligible"], json!(false));
    let restrictions = contract["scope_restrictions"]
        .as_array()
        .expect("restrictions");
    assert!(restrictions.contains(&json!("current_action_not_overridable")));
}
