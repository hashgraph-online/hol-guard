use guard_contracts::McpToolPolicyObservationV1;
use serde_json::Value;

use super::super::tests::settled;
use super::super::*;
use crate::hook_direct::saved_decision::review_request::browser::{
    as_hook_filed, hook_server_identity_hash,
};
use crate::mcp_tool_policy_grants::normalized_browser_intent;

const RISKS: [&str; 1] = ["browser_interaction"];

fn relay_filed() -> Value {
    let subject = super::super::tests::subject();
    let intent = normalized_browser_intent(&subject.artifact, &subject.arguments)
        .expect("normalizes")
        .expect("browser intent");
    filed_intent(&intent).expect("filed")
}

/// The site selectors the hook of `harness` files a grant under for the
/// relay's call, the way `hook_direct_review_browser::browser_intent` does.
fn hook_grants(home: &Path, harness: &str) -> Vec<String> {
    let hooked = as_hook_filed(&relay_filed(), harness).expect("hook form");
    let hash = driver_identity_hash(home, &hooked).expect("hook driver identity");
    let arguments = arguments_map(&super::super::tests::subject().arguments);
    let scoped = scoped_intent(&hooked, Some(&hash), &arguments, harness, None);
    site_grant_selectors(&scoped, &RISKS)
}

#[test]
fn the_hook_form_names_the_hook_identity_and_no_schema() {
    let hooked = as_hook_filed(&relay_filed(), "codex").expect("hook form");
    assert_eq!(
        hooked["mcp_server_identity_hash"],
        hook_server_identity_hash("codex", "playwright")
    );
    assert!(hooked.get("mcp_schema_hash").is_none());
    assert!(as_hook_filed(&hooked, "codex").is_none());
    assert!(as_hook_filed(&relay_filed(), "").is_none());
}

#[test]
fn a_site_grant_the_hook_filed_is_tried_after_the_relays_own() {
    let home = tempfile::tempdir().expect("home");
    let hooked = hook_grants(home.path(), "codex");
    assert!(!hooked.is_empty());
    let tried = settled(None, Some(home.path()));
    let first_hook = tried.iter().position(|selector| hooked.contains(selector));
    let first_hook = first_hook.expect("a hook-filed site grant is tried");
    assert!(
        first_hook > 0,
        "the relay's own site grants come first: {tried:?}"
    );
    assert!(tried[..first_hook]
        .iter()
        .all(|selector| selector.starts_with("browser-grant:v2:")));
}

#[test]
fn another_harness_hook_grant_is_not_tried() {
    let home = tempfile::tempdir().expect("home");
    let other = hook_grants(home.path(), "claude-code");
    let tried = settled(None, Some(home.path()));
    assert!(other.iter().all(|selector| !tried.contains(selector)));
}

#[test]
fn a_changed_schema_ends_the_hook_grants_too() {
    let home = tempfile::tempdir().expect("home");
    let hooked = hook_grants(home.path(), "codex");
    let mut older = relay_filed();
    older["mcp_schema_hash"] = Value::String("b".repeat(64));
    driver_identity_hash(home.path(), &older).expect("older schema recorded");
    let connection = open(home.path()).expect("store");
    let mut observed = Vec::new();
    let tried = loop {
        match super::super::tests::selectors_with(&observed) {
            Ok(selectors) => break selectors,
            Err(Stop::Need(need)) => {
                let result = answer(Some(&connection), None, &need).expect("answered");
                observed.push(McpToolPolicyObservationV1 { need, result });
            }
            Err(_) => panic!("expected selectors or a scope need"),
        }
    };
    assert_eq!(
        observed.len(),
        1,
        "no hook lookup without the relay's identity"
    );
    assert!(hooked.iter().all(|selector| !tried.contains(selector)));
    assert!(tried
        .iter()
        .all(|selector| selector.starts_with("mcp-temporary-grant:v1:")));
}

#[test]
fn a_recorded_schema_change_ends_the_hook_grants_on_the_resident_path() {
    let home = tempfile::tempdir().expect("home");
    let hooked = hook_grants(home.path(), "codex");
    let mut older = relay_filed();
    older["mcp_schema_hash"] = Value::String("b".repeat(64));
    driver_identity_hash(home.path(), &older).expect("older schema recorded");
    // The resident path records the new schema, which ends the relay's grants.
    let tried = settled(None, Some(home.path()));
    assert!(tried
        .iter()
        .any(|selector| selector.starts_with("browser-grant:v2:")));
    assert!(hooked.iter().all(|selector| !tried.contains(selector)));
}

const HANDED: &str = "dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44";

/// The selectors only the hook's grant bound to harness session `digest` names.
fn hook_session_grants(home: &Path, digest: &str) -> Vec<String> {
    let hooked = as_hook_filed(&relay_filed(), "codex").expect("hook form");
    let hash = driver_identity_hash(home, &hooked).expect("hook driver identity");
    let arguments = arguments_map(&super::super::tests::subject().arguments);
    let mut scoped = scoped_intent(&hooked, Some(&hash), &arguments, "codex", None);
    scoped["session_ref_digest"] = Value::String(digest.to_owned());
    let unbound = hook_grants(home, "codex");
    site_grant_selectors(&scoped, &RISKS)
        .into_iter()
        .filter(|selector| !unbound.contains(selector))
        .collect()
}

/// Records the hook's handoff of `digest` for the fixture's call.
fn hand_over(home: &Path, digest: &str) {
    let hooked = as_hook_filed(&relay_filed(), "codex").expect("hook form");
    let text = |key| hooked[key].as_str().expect("named").to_owned();
    let arguments = arguments_map(&super::super::tests::subject().arguments);
    let call = crate::relay_session_handoff::call_digest(
        "codex",
        &text("mcp_server_identity_hash"),
        &text("mcp_tool_name"),
        &arguments,
    )
    .expect("call digest");
    crate::relay_session_handoff::Handoff {
        guard_home: home.to_path_buf(),
        call_digest: call,
        session_ref_digest: digest.to_owned(),
        server_identity_hash: text("mcp_server_identity_hash"),
    }
    .record();
}

#[test]
fn a_session_the_hook_handed_over_scopes_its_grants_on_the_relay() {
    let home = tempfile::tempdir().expect("home");
    let bound = hook_session_grants(home.path(), HANDED);
    assert!(!bound.is_empty(), "a session-site grant names the session");
    let noise = "a".repeat(32);
    let before = settled(Some(&noise), Some(home.path()));
    assert!(bound.iter().all(|selector| !before.contains(selector)));
    hand_over(home.path(), HANDED);
    let tried = settled(Some(&noise), Some(home.path()));
    assert!(
        bound.iter().all(|selector| tried.contains(selector)),
        "{tried:?}"
    );
    let other = hook_session_grants(home.path(), &"e".repeat(64));
    assert!(other.iter().all(|selector| !tried.contains(selector)));
}

#[test]
fn a_call_outside_a_relay_session_takes_no_handoff() {
    let home = tempfile::tempdir().expect("home");
    hand_over(home.path(), HANDED);
    let bound = hook_session_grants(home.path(), HANDED);
    let tried = settled(None, Some(home.path()));
    assert!(bound.iter().all(|selector| !tried.contains(selector)));
}

#[test]
fn another_relay_cannot_borrow_a_handed_session() {
    let home = tempfile::tempdir().expect("home");
    let bound = hook_session_grants(home.path(), HANDED);
    hand_over(home.path(), HANDED);
    let owner = settled(Some(&"a".repeat(32)), Some(home.path()));
    assert!(bound.iter().all(|selector| owner.contains(selector)));
    // Another relay that sends the identical call gets nothing, now or after a fresh handoff.
    let other = "b".repeat(32);
    let borrowed = settled(Some(&other), Some(home.path()));
    assert!(bound.iter().all(|selector| !borrowed.contains(selector)));
    hand_over(home.path(), HANDED);
    let borrowed = settled(Some(&other), Some(home.path()));
    assert!(bound.iter().all(|selector| !borrowed.contains(selector)));
}

const CURSOR: &str = "cursor";
const PACKAGE: &str = "@playwright/mcp";

/// The fixture's call made by a Cursor relay whose own launch runs `PACKAGE`.
fn cursor_subject(session: &str) -> McpToolPolicySubjectV1 {
    let mut subject = super::super::tests::subject();
    subject.harness = CURSOR.to_owned();
    subject.noise_session = Some(session.to_owned());
    subject.artifact.metadata["mcp_server_identity"]["package_name"] = Value::from(PACKAGE);
    subject
}

/// The hook form Cursor's hook files the fixture's call under: it names the server by the
/// package its launch runs, not by its configuration key.
fn cursor_hook_form() -> Value {
    let mut filed = relay_filed();
    filed["mcp_server_name"] = Value::from(PACKAGE);
    as_hook_filed(&filed, CURSOR).expect("hook form")
}

/// The selectors the relay tries for `subject`, answering each need from `home`.
fn settled_for(subject: &McpToolPolicySubjectV1, home: &Path) -> Vec<String> {
    let intent = normalized_browser_intent(&subject.artifact, &subject.arguments)
        .expect("normalizes")
        .expect("browser intent");
    let risks = vec![RISKS[0].to_owned()];
    let mut observed = Vec::new();
    for _ in 0..6 {
        let ctx = Ctx {
            observations: &observed,
            lookup: None,
            memo: None,
            catalog: None,
            provider_store: None,
            page_url: None,
            page_script_hashes: &[],
        };
        match selectors_in_order(&ctx, Phase::Initial, subject, Some(&intent), &risks) {
            Ok(selectors) => return selectors,
            Err(Stop::Need(need)) => {
                let result = if crate::relay_session_handoff::is_need(&need) {
                    crate::relay_session_handoff::answer(Some(home), &need)
                } else {
                    crate::browser_agent_site_grants::answer(None, Some(home), &need)
                        .or_else(|| answer(None, Some(home), &need))
                };
                observed.push(McpToolPolicyObservationV1 {
                    need,
                    result: result.unwrap(),
                });
            }
            Err(_) => panic!("expected selectors or a scope need"),
        }
    }
    panic!("the flow kept asking for the driver scope");
}

#[test]
fn a_cursor_relay_takes_the_session_its_hook_handed_over_under_the_launched_package() {
    let home = tempfile::tempdir().expect("home");
    let hooked = cursor_hook_form();
    let text = |key: &str| hooked[key].as_str().expect("named").to_owned();
    let subject = cursor_subject(&"a".repeat(32));
    let arguments = arguments_map(&subject.arguments);
    let hash = driver_identity_hash(home.path(), &hooked).expect("hook driver identity");
    let mut scoped = scoped_intent(&hooked, Some(&hash), &arguments, CURSOR, None);
    let unbound = site_grant_selectors(&scoped, &RISKS);
    scoped["session_ref_digest"] = Value::String(HANDED.to_owned());
    let bound: Vec<String> = site_grant_selectors(&scoped, &RISKS)
        .into_iter()
        .filter(|selector| !unbound.contains(selector))
        .collect();
    assert!(!bound.is_empty(), "a session-site grant names the session");
    let call = crate::relay_session_handoff::call_digest(
        CURSOR,
        &text("mcp_server_identity_hash"),
        &text("mcp_tool_name"),
        &arguments,
    )
    .expect("call digest");
    crate::relay_session_handoff::Handoff {
        guard_home: home.path().to_path_buf(),
        call_digest: call,
        session_ref_digest: HANDED.to_owned(),
        server_identity_hash: text("mcp_server_identity_hash"),
    }
    .record();
    let tried = settled_for(&subject, home.path());
    assert!(
        unbound.iter().all(|selector| tried.contains(selector)),
        "the hook's grants under the launched package are tried: {tried:?}"
    );
    assert!(
        bound.iter().all(|selector| tried.contains(selector)),
        "the handed session scopes the hook's grants: {tried:?}"
    );
}

/// The card and "First time on this site" read the kind back from the filed intent.
#[test]
fn a_filed_intent_keeps_the_kind_of_secret_a_call_types() {
    let mut subject = super::super::tests::subject();
    subject.artifact.command = Some("browser_type".to_owned());
    let typed = [
        ("element", "Password"),
        ("ref", "e1"),
        ("text", "example words"),
    ];
    subject.arguments = guard_contracts::McpToolArgumentsV1::Mapping {
        entries: typed
            .map(|(key, value)| (key.to_owned(), Value::from(value)))
            .into_iter()
            .collect(),
    };
    let intent = normalized_browser_intent(&subject.artifact, &subject.arguments)
        .expect("normalizes")
        .expect("browser intent");
    let filed = filed_intent(&intent).expect("filed");
    assert_eq!(filed["secret_kind"], serde_json::json!("password"));
    assert!(!filed.to_string().contains("example words"));
}
