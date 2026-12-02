use super::super::tests::{binding, local_store, sign_decision, SIGNED_AT};
use super::*;
use rusqlite::params;
use serde_json::{Map, Value};

const HARNESS: &str = "claude-code";

fn navigation(url: &str) -> Map<String, Value> {
    json!({
        "hook_event_name": "PreToolUse",
        "session_id": "site-grant-session",
        "tool_use_id": "site-grant-call",
        "tool_name": "mcp__playwright__browser_navigate",
        "tool_input": {"url": url},
    })
    .as_object()
    .unwrap()
    .clone()
}

fn review(reason_code: &str) -> Object {
    json!({
        "decision": "ask",
        "minimum_action": "review",
        "policy_action": "review",
        "reason_code": reason_code,
        "reason": "Review this browser action.",
        "action": {"action_type": "mcp_tool", "event": "PreToolUse"},
    })
    .as_object()
    .unwrap()
    .clone()
}

/// A signed approval-gate allow saved for `selector`, as the site grant files it.
fn save_grant(connection: &Connection, selector: &str) {
    connection
        .execute(
            "insert into policy_decisions
             (harness, scope, artifact_id, action, artifact_hash, source, created_at, updated_at,
              expires_at)
             values (?1, 'artifact', ?2, 'allow', null, 'approval-gate', ?3, ?3, '2999-01-01T00:00:00+00:00')",
            params![HARNESS, selector, SIGNED_AT],
        )
        .unwrap();
    sign_decision(connection, connection.last_insert_rowid());
}

struct Call {
    payload: Map<String, Value>,
    home: String,
    workspace: String,
}

fn context<'a>(
    call: &'a Call,
    binding: &'a crate::policy_store::policy_store_direct_lane::DirectLaneBinding,
) -> Context<'a> {
    Context {
        harness: HARNESS,
        payload: &call.payload,
        recorded_payload: &call.payload,
        workspace: &call.workspace,
        home_dir: &call.home,
        guard_home: &call.home,
        binding,
        hint: None,
    }
}

#[cfg(unix)]
#[test]
fn a_site_grant_answers_a_hook_review_on_its_site() {
    let (path, connection) = local_store("site-grant-answer");
    let home = path.parent().unwrap().to_str().unwrap().to_owned();
    let workspace = super::super::tests::workspace("site-grant-answer");
    let bound = binding();
    let seed = Call {
        payload: navigation("https://docs.example.test/guide/getting-started"),
        home: home.clone(),
        workspace: workspace.clone(),
    };
    let result = review(BROWSER_REVIEW_CODE);
    let seeded = selectors(&context(&seed, &bound), &result);
    let site = seeded
        .iter()
        .find(|selector| {
            selector
                .rsplit_once(":site:")
                .is_some_and(|(head, tail)| !tail.contains(':') && !head.contains(":session:"))
        })
        .expect("a reviewed navigation offers the site selector")
        .clone();
    // No grant yet: the review stands and nothing is looked up.
    assert_eq!(
        answer(&context(&seed, &bound), &connection, &result, &seeded).unwrap(),
        None
    );
    save_grant(&connection, &site);
    // Another page of the same site is covered by the grant.
    let later = Call {
        payload: navigation("https://docs.example.test/reference/api"),
        home: home.clone(),
        workspace: workspace.clone(),
    };
    let later_selectors = selectors(&context(&later, &bound), &result);
    assert!(later_selectors.contains(&site), "{later_selectors:?}");
    let answered = answer(
        &context(&later, &bound),
        &connection,
        &result,
        &later_selectors,
    )
    .unwrap()
    .expect("the site grant answers the review");
    assert_eq!(answered["approval_reuse_status"], json!("accepted"));
    // Another site is not.
    let elsewhere = Call {
        payload: navigation("https://other.example.test/reference/api"),
        home,
        workspace,
    };
    let other = selectors(&context(&elsewhere, &bound), &result);
    assert!(!other.contains(&site));
    assert_eq!(
        answer(&context(&elsewhere, &bound), &connection, &result, &other).unwrap(),
        None
    );
}

#[cfg(unix)]
#[test]
fn a_review_another_layer_raised_is_never_answered_by_a_site_grant() {
    let (path, _connection) = local_store("site-grant-layers");
    let home = path.parent().unwrap().to_str().unwrap().to_owned();
    let workspace = super::super::tests::workspace("site-grant-layers");
    let bound = binding();
    let call = Call {
        payload: navigation("https://docs.example.test/reference/api"),
        home,
        workspace,
    };
    for code in ["provider-integration-review", "native_browser_debug_port"] {
        assert!(
            selectors(&context(&call, &bound), &review(code)).is_empty(),
            "{code}"
        );
    }
    let mut reapproval = review(BROWSER_REVIEW_CODE);
    reapproval.insert("minimum_action".to_owned(), json!("require-reapproval"));
    assert!(selectors(&context(&call, &bound), &reapproval).is_empty());
}

#[test]
fn only_the_approval_gates_allow_for_that_selector_covers() {
    let decision = |action: &str, source: &str, artifact: &str| json!({"decision": {"scope": "artifact", "artifact_id": artifact, "action": action, "source": source}});
    assert!(covers(&decision("allow", "approval-gate", "s"), "s"));
    assert!(!covers(&decision("block", "approval-gate", "s"), "s"));
    assert!(!covers(&decision("allow", "cloud-sync", "s"), "s"));
    assert!(!covers(&decision("allow", "approval-gate", "t"), "s"));
    let mut ignored = decision("allow", "approval-gate", "s");
    ignored["ignored_local_integrity"] = json!(true);
    assert!(!covers(&ignored, "s"));
    assert!(!covers(&json!({"decision": null}), "s"));
}
