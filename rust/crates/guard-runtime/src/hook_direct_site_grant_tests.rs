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

/// The `session-site` selector, the only grant a hook call reaches: a hook names
/// no launch command, so the browser may be the user's own.
fn session_site(selectors: &SiteSelectors) -> String {
    let grants: Vec<&String> = selectors
        .iter()
        .filter(|selector| {
            selector
                .rsplit_once(":site:")
                .is_some_and(|(_, tail)| !tail.contains(':'))
        })
        .collect();
    assert_eq!(grants.len(), 1, "{grants:?}");
    assert!(grants[0].contains(":session:"), "{grants:?}");
    grants[0].clone()
}

/// A signed approval-gate block saved for a site deny `selector`.
fn save_deny(connection: &Connection, selector: &str) {
    connection
        .execute(
            "insert into policy_decisions
             (harness, scope, artifact_id, action, artifact_hash, source, created_at, updated_at,
              expires_at)
             values (?1, 'artifact', ?2, 'block', null, 'approval-gate', ?3, ?3, null)",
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
    let site = session_site(&seeded);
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
fn a_grant_saved_on_another_route_answers_this_agents_hook_review() {
    let (path, connection) = local_store("site-grant-route");
    let home = path.parent().unwrap().to_str().unwrap().to_owned();
    let bound = binding();
    let result = review(BROWSER_REVIEW_CODE);
    let call = Call {
        payload: navigation("https://docs.example.test/guide/getting-started"),
        home: home.clone(),
        workspace: super::super::tests::workspace("site-grant-route"),
    };
    // The same session and site, filed under the driver identity of another route.
    let relayed = |own: &str| {
        let (driver, _) = own["browser-grant:v2:".len()..].split_once(':').unwrap();
        own.replace(driver, &"f".repeat(driver.len()))
    };
    // A hook that names no launch may drive the user's own browser, so a grant given to
    // another driver, perhaps in a separate profile, does not answer it.
    let unlaunched = selectors(&context(&call, &bound), &result);
    save_grant(&connection, &relayed(&session_site(&unlaunched)));
    assert_eq!(
        answer(&context(&call, &bound), &connection, &result, &unlaunched).unwrap(),
        None,
        "a call that may be in the user's own browser"
    );
    // Once the harness declares a browser Playwright starts in its own profile, the call is
    // routine and the other route's grant for this session and site answers it. A fresh store
    // keeps the grant saved above out of the checks below.
    let (path, connection) = local_store("site-grant-route-launched");
    let home = path.parent().unwrap().to_str().unwrap().to_owned();
    let call = Call {
        payload: navigation("https://docs.example.test/guide/getting-started"),
        home: home.clone(),
        workspace: super::super::tests::workspace("site-grant-route-launched"),
    };
    let state = json!({
        "mcpServers": {"playwright": {"command": "npx", "args": ["@playwright/mcp"]}}
    });
    std::fs::write(
        std::path::Path::new(&home).join(".claude.json"),
        state.to_string(),
    )
    .unwrap();
    let wanted = selectors(&context(&call, &bound), &result);
    let own = wanted
        .iter()
        .find(|selector| {
            selector.contains(":session:")
                && selector
                    .rsplit_once(":site:")
                    .is_some_and(|(_, tail)| !tail.contains(':'))
        })
        .cloned()
        .unwrap_or_else(|| panic!("no session-site selector in {wanted:?}"));
    let relayed = relayed(&own);
    assert!(!wanted.grant.contains(&relayed));
    save_grant(&connection, &relayed.replace(":site:", ":category:"));
    assert_eq!(
        answer(&context(&call, &bound), &connection, &result, &wanted).unwrap(),
        None,
        "another site part is another grant"
    );
    save_grant(&connection, &relayed);
    let answered = answer(&context(&call, &bound), &connection, &result, &wanted)
        .unwrap()
        .expect("the other route's grant answers the review");
    assert_eq!(answered["approval_reuse_status"], json!("accepted"));
}

#[cfg(unix)]
#[test]
fn another_harness_session_is_not_covered_by_the_grant() {
    let (path, connection) = local_store("site-grant-session");
    let home = path.parent().unwrap().to_str().unwrap().to_owned();
    let workspace = super::super::tests::workspace("site-grant-session");
    let bound = binding();
    let result = review(BROWSER_REVIEW_CODE);
    let seed = Call {
        payload: navigation("https://docs.example.test/guide/getting-started"),
        home: home.clone(),
        workspace: workspace.clone(),
    };
    let site = session_site(&selectors(&context(&seed, &bound), &result));
    save_grant(&connection, &site);
    let mut payload = navigation("https://docs.example.test/reference/api");
    payload.insert("session_id".to_owned(), json!("another-site-grant-session"));
    let other = Call {
        payload,
        home: home.clone(),
        workspace: workspace.clone(),
    };
    let wanted = selectors(&context(&other, &bound), &result);
    assert!(!wanted.contains(&site));
    assert_eq!(
        answer(&context(&other, &bound), &connection, &result, &wanted).unwrap(),
        None
    );
    // A call that names no session reaches no grant.
    let mut payload = navigation("https://docs.example.test/reference/api");
    payload.remove("session_id");
    let unnamed = Call {
        payload,
        home,
        workspace,
    };
    assert!(selectors(&context(&unnamed, &bound), &result).is_empty());
}

#[cfg(unix)]
#[test]
fn a_site_deny_outranks_the_site_grant() {
    let (path, connection) = local_store("site-grant-deny");
    let home = path.parent().unwrap().to_str().unwrap().to_owned();
    let workspace = super::super::tests::workspace("site-grant-deny");
    let bound = binding();
    let result = review(BROWSER_REVIEW_CODE);
    let call = Call {
        payload: navigation("https://docs.example.test/reference/api"),
        home,
        workspace,
    };
    let wanted = selectors(&context(&call, &bound), &result);
    save_grant(&connection, &session_site(&wanted));
    assert!(
        answer(&context(&call, &bound), &connection, &result, &wanted)
            .unwrap()
            .is_some()
    );
    assert!(!wanted.deny.is_empty());
    save_deny(&connection, &wanted.deny[0]);
    assert_eq!(
        answer(&context(&call, &bound), &connection, &result, &wanted).unwrap(),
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
    // The shipped unreviewed-tool setting alone raised this one, so it is the browser review still.
    reapproval.insert(
        "reason_code".to_owned(),
        json!("native_browser_reapproval_required"),
    );
    assert!(!selectors(&context(&call, &bound), &reapproval).is_empty());
    reapproval.insert("minimum_action".to_owned(), json!("block"));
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

#[cfg(unix)]
#[test]
fn a_review_a_provider_upheld_is_never_answered_by_a_site_grant() {
    use crate::mcp_tool_policy_provider::hook;
    let (path, _connection) = local_store("site-grant-provider");
    let home = path.parent().unwrap().to_str().unwrap().to_owned();
    let workspace = super::super::tests::workspace("site-grant-provider");
    let bound = binding();
    let mut payload = navigation("https://docs.example.test/reference/api");
    payload.insert(
        "session_id".to_owned(),
        json!("site-grant-provider-session"),
    );
    payload.insert("tool_use_id".to_owned(), json!("site-grant-provider-call"));
    let call = Call {
        payload,
        home,
        workspace,
    };
    let result = review(BROWSER_REVIEW_CODE);
    assert!(!selectors(&context(&call, &bound), &result).is_empty());
    // A provider's warning upheld the review and kept its reason code.
    let session = hook::session_id_of(HARNESS, &call.payload).unwrap();
    hook::hold_signals_for_test(
        &session,
        Some("site-grant-provider-call"),
        vec!["provider-integration-review:synthetic-provider".to_owned()],
    );
    assert!(selectors(&context(&call, &bound), &result).is_empty());
}

#[cfg(unix)]
#[test]
fn a_saved_site_deny_is_not_a_product_browser_approval() {
    for (server, label) in [("Claude_Browser", "pane"), ("claude-in-chrome", "chrome")] {
        let name = format!("product-browser-site-deny-{label}");
        let (path, connection) = local_store(&name);
        let home = path.parent().unwrap().to_str().unwrap().to_owned();
        let bound = binding();
        let url = "https://docs.example.test/reference/api";
        let mut payload = navigation(url);
        payload.insert("permission_mode".into(), json!("default"));
        payload.insert(
            "tool_name".into(),
            json!(format!("mcp__{server}__navigate")),
        );
        let call = Call {
            payload,
            home,
            workspace: super::super::tests::workspace(&name),
        };
        let context = context(&call, &bound);
        let result = review(BROWSER_REVIEW_CODE);
        let wanted = selectors(&context, &result);
        // Exercise the actual signed store lookup independent of profile
        // grant eligibility; both site and site-group selectors are derived
        // from the same destination as the relay's denial.
        let deny = call_deny_selectors(None, Some(url));
        assert!(!deny.is_empty());
        assert!(!denied(&context, &connection, &deny).unwrap());
        save_deny(&connection, &deny[0]);
        assert!(denied(&context, &connection, &deny).unwrap());
        // A product without a verifiable relay must not forward merely
        // because its own permission mode asks about the destination.
        assert!(!wanted.relay);
        for grant in wanted.grant.iter() {
            save_grant(&connection, grant);
        }
        assert_eq!(
            answer(&context, &connection, &result, &wanted).unwrap(),
            None
        );
    }
}
