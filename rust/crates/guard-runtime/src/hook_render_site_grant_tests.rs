use super::*;
use guard_contracts::POLICY_DECISION_LOOKUP_REQUEST_SCHEMA;
use rusqlite::Connection;
use serde_json::json;

const HARNESS: &str = "claude-code";

fn object(value: Value) -> Object {
    value.as_object().unwrap().clone()
}

fn review(reason_code: &str) -> Value {
    json!({
        "decision": "ask",
        "minimum_action": "review",
        "policy_action": "review",
        "reason_code": reason_code,
        "reason": "Review this browser action.",
        "action": {"action_type": "mcp_tool", "event": "PreToolUse"},
    })
}

fn inputs(url: &str, reason_code: &str) -> Object {
    object(json!({
        "check": "action",
        "payload": {
            "hook_event_name": "PreToolUse",
            "session_id": "render-site-grant-session",
            "tool_use_id": "render-site-grant-call",
            "tool_name": "mcp__playwright__browser_navigate",
            "tool_input": {"url": url},
        },
        "review": review(reason_code),
    }))
}

/// The `session-site` selector, the only grant a hook call reaches.
fn site_selector(selectors: &[String]) -> String {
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

fn lookup_request(store: &Path) -> PolicyDecisionLookupRequestV1 {
    crate::strict_json::from_value(json!({
        "schema": POLICY_DECISION_LOOKUP_REQUEST_SCHEMA,
        "store_path": store.to_str().unwrap(),
        "guard_home": store.parent().unwrap().to_str().unwrap(),
        "harness": HARNESS,
        "now": "2026-01-01T00:00:00+00:00",
        "consume_one_shot": false,
    }))
    .unwrap()
}

fn found(artifact_id: &str, action: &str, source: &str) -> Value {
    json!({"decision": {"scope": "artifact", "artifact_id": artifact_id, "action": action, "source": source}})
}

#[test]
fn only_the_browser_review_a_payload_names_offers_site_selectors() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path().to_str().unwrap();
    let url = "https://docs.example.test/guide/getting-started";
    assert!(!selectors(HARNESS, &inputs(url, "native_mcp_tool_review"), home, None).is_empty());
    for code in ["provider-integration-review", "native_browser_debug_port"] {
        assert!(
            selectors(HARNESS, &inputs(url, code), home, None).is_empty(),
            "{code}"
        );
    }
    let mut no_payload = inputs(url, "native_mcp_tool_review");
    no_payload.remove("payload");
    assert!(selectors(HARNESS, &no_payload, home, None).is_empty());
    let mut no_review = inputs(url, "native_mcp_tool_review");
    no_review.remove("review");
    assert!(selectors(HARNESS, &no_review, home, None).is_empty());
}

#[test]
fn the_shipped_reapproval_review_offers_the_same_site_selectors() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path().to_str().unwrap();
    let url = "https://docs.example.test/guide/getting-started";
    let with_action = |code: &str, action: &str| {
        let mut hook = inputs(url, code);
        let review = hook.get_mut("review").unwrap();
        review["minimum_action"] = json!(action);
        review["policy_action"] = json!(action);
        selectors(HARNESS, &hook, home, None)
    };
    let shipped = with_action("native_browser_reapproval_required", "require-reapproval");
    let asked = with_action("native_mcp_tool_review", "review");
    assert_eq!(site_selector(&shipped.grant), site_selector(&asked.grant));
    // Another tool's re-approval and a browser block are never answered by a site grant.
    assert!(with_action("native_command_reapproval_required", "require-reapproval").is_empty());
    assert!(with_action("native_browser_reapproval_required", "block").is_empty());
}

#[test]
fn a_saved_row_under_a_site_selector_asks_for_the_lookup() {
    let home = tempfile::tempdir().unwrap();
    let store = home.path().join("guard.db");
    let connection = Connection::open(&store).unwrap();
    connection
        .execute_batch(
            "create table policy_decisions (harness text, scope text, artifact_id text, \
             artifact_hash text)",
        )
        .unwrap();
    let only = |selector: &str| SiteSelectors {
        grant: vec![selector.to_owned()],
        ..SiteSelectors::default()
    };
    let wanted = only("browser-grant:site:a");
    assert!(!saved(&store, HARNESS, &wanted));
    connection
        .execute(
            "insert into policy_decisions values (?1, 'artifact', 'browser-grant:site:a', null)",
            params![HARNESS],
        )
        .unwrap();
    assert!(saved(&store, HARNESS, &wanted));
    assert!(!saved(&store, HARNESS, &only("browser-grant:site:b")));
    let relayed = SiteSelectors {
        relay: true,
        ..SiteSelectors::default()
    };
    assert!(saved(&home.path().join("missing.db"), HARNESS, &relayed));
    assert!(!saved(&store, "codex", &wanted));
    assert!(!saved(&home.path().join("missing.db"), HARNESS, &wanted));
}

#[test]
fn only_the_approval_gates_allow_for_the_site_answers_the_review() {
    let home = tempfile::tempdir().unwrap();
    let guard_home = home.path().to_str().unwrap();
    let url = "https://docs.example.test/reference/api";
    let wanted = selectors(
        HARNESS,
        &inputs(url, "native_mcp_tool_review"),
        guard_home,
        None,
    );
    let site = site_selector(&wanted);
    let verdict = object(review("native_mcp_tool_review"));
    let mut lookup = lookup_request(&home.path().join("guard.db"));
    let grant = |action: &'static str, source: &'static str| {
        let site = site.clone();
        move |request: &PolicyDecisionLookupRequestV1| -> Result<Value, String> {
            assert_eq!(request.artifact_hash, None);
            let id = request.artifact_id.clone().unwrap();
            Ok(if id == site {
                found(&id, action, source)
            } else {
                json!({"decision": null})
            })
        }
    };
    let (allowed, status) = answer(
        &mut lookup,
        &verdict,
        &wanted,
        grant("allow", "approval-gate"),
    )
    .expect("the site grant answers the review");
    assert_eq!(status, "accepted");
    assert_eq!(allowed["decision"], json!("allow"));
    assert_eq!(allowed["reason_code"], json!("temporary-mcp-grant"));
    assert!(answer(
        &mut lookup,
        &verdict,
        &wanted,
        grant("block", "approval-gate")
    )
    .is_none());
    assert!(answer(&mut lookup, &verdict, &wanted, grant("allow", "cloud-sync")).is_none());
    // A failed lookup keeps the review.
    let failing = |_: &PolicyDecisionLookupRequestV1| Err::<Value, String>("unreadable".to_owned());
    assert!(answer(&mut lookup, &verdict, &wanted, failing).is_none());
    // Another site's grant does not cover it.
    let elsewhere = selectors(
        HARNESS,
        &inputs("https://other.example.test/", "native_mcp_tool_review"),
        guard_home,
        None,
    );
    assert!(!elsewhere.contains(&site));
    assert!(answer(
        &mut lookup,
        &verdict,
        &elsewhere,
        grant("allow", "approval-gate")
    )
    .is_none());
    // A saved site deny outranks the grant, and an unreadable deny keeps the review.
    assert!(!wanted.deny.is_empty());
    let deny = wanted.deny[0].clone();
    let denied = {
        let (site, deny) = (site.clone(), deny.clone());
        move |request: &PolicyDecisionLookupRequestV1| -> Result<Value, String> {
            let id = request.artifact_id.clone().unwrap();
            Ok(if id == deny {
                found(&id, "block", "approval-gate")
            } else if id == site {
                found(&id, "allow", "approval-gate")
            } else {
                json!({"decision": null})
            })
        }
    };
    assert!(answer(&mut lookup, &verdict, &wanted, denied).is_none());
    let unreadable_deny = move |request: &PolicyDecisionLookupRequestV1| -> Result<Value, String> {
        let id = request.artifact_id.clone().unwrap();
        if id == deny {
            return Err("unreadable".to_owned());
        }
        Ok(found(&id, "allow", "approval-gate"))
    };
    assert!(answer(&mut lookup, &verdict, &wanted, unreadable_deny).is_none());
    // A block saved after the deny pass, while the grant was read, still outranks the grant.
    let deny = wanted.deny[0].clone();
    let deny_reads = std::cell::Cell::new(0);
    let blocked_late = |request: &PolicyDecisionLookupRequestV1| -> Result<Value, String> {
        let id = request.artifact_id.clone().unwrap();
        if id == deny {
            deny_reads.set(deny_reads.get() + 1);
            return Ok(if deny_reads.get() > 1 {
                found(&id, "block", "approval-gate")
            } else {
                json!({"decision": null})
            });
        }
        Ok(if id == site {
            found(&id, "allow", "approval-gate")
        } else {
            json!({"decision": null})
        })
    };
    assert!(answer(&mut lookup, &verdict, &wanted, blocked_late).is_none());
    assert_eq!(deny_reads.get(), 2);
}

/// The render path reads the launch from the harness home the lane was bound to, as the direct
/// path does, so the declared profile decides whether a plain `site` grant is offered. In the
/// user's own browser such a grant counts only once the browser itself is allowed.
#[test]
fn the_bound_harness_home_names_the_launch_the_selectors_read() {
    let site_wide = |selectors: &[String]| {
        selectors.iter().any(|selector| {
            selector.contains(":site:")
                && !selector.contains(":session:")
                && !crate::browser_own_gate::needs_gate(selector)
        })
    };
    let selectors_for = |flag: &str| {
        let home = tempfile::tempdir().expect("user home");
        let state = json!({"mcpServers": {"playwright": {
            "command": "npx", "args": ["-y", "@playwright/mcp", flag],
        }}});
        std::fs::write(home.path().join(".claude.json"), state.to_string()).expect("state");
        let session = home.path().join("project");
        std::fs::create_dir(&session).expect("session");
        let guard_home = tempfile::tempdir().expect("guard home");
        let mut hook = inputs("https://docs.example.test/guide", "native_mcp_tool_review");
        hook["payload"]["cwd"] = json!(session.to_str().expect("utf-8 session"));
        selectors(
            HARNESS,
            &hook,
            guard_home.path().to_str().expect("utf-8 guard home"),
            home.path().to_str(),
        )
    };
    assert!(site_wide(&selectors_for("--isolated")));
    assert!(!site_wide(&selectors_for("--shared")));
}

/// With no bound lane, the home the hook reported names the launch, so the site-wide grant the
/// review offered is the one the render path reads. A bound home still wins.
#[test]
fn the_hook_home_names_the_launch_when_no_lane_is_bound() {
    let home = tempfile::tempdir().expect("user home");
    let state = json!({"mcpServers": {"playwright": {
        "command": "npx", "args": ["-y", "@playwright/mcp"],
    }}});
    std::fs::write(home.path().join(".claude.json"), state.to_string()).expect("state");
    let session = home.path().join("project");
    std::fs::create_dir(&session).expect("session");
    let guard_home = tempfile::tempdir().expect("guard home");
    let reported = home.path().to_str().expect("utf-8 home");
    let mut hook = inputs("https://docs.example.test/guide", "native_mcp_tool_review");
    hook["payload"]["cwd"] = json!(session.to_str().expect("utf-8 session"));
    hook.insert("home_dir".to_owned(), json!(reported));

    assert_eq!(launch_home(None, &hook).as_deref(), Some(reported));
    assert_eq!(
        launch_home(Some("/bound/home".to_owned()), &hook).as_deref(),
        Some("/bound/home")
    );
    let mut unnamed = hook.clone();
    unnamed.insert("home_dir".to_owned(), json!(""));
    assert_eq!(launch_home(None, &unnamed), None);

    let launch = launch_home(None, &hook);
    let found = selectors(
        HARNESS,
        &hook,
        guard_home.path().to_str().expect("utf-8 guard home"),
        launch.as_deref(),
    );
    assert!(
        found
            .grant
            .iter()
            .any(|selector| selector.contains(":site:") && !selector.contains(":session:")),
        "{:?}",
        found.grant
    );
}

#[test]
fn a_call_the_relay_decides_is_passed_on_without_a_lookup() {
    let home = tempfile::tempdir().unwrap();
    let mut lookup = lookup_request(&home.path().join("guard.db"));
    let relayed = SiteSelectors {
        relay: true,
        ..SiteSelectors::default()
    };
    let verdict = object(review("native_mcp_tool_review"));
    let never = |_: &PolicyDecisionLookupRequestV1| -> Result<Value, String> {
        panic!("the relay decides the call")
    };
    let (passed, status) = answer(&mut lookup, &verdict, &relayed, never).unwrap();
    assert_eq!(status, "accepted");
    assert_eq!(passed["reason_code"], json!(relay::RELAY_REASON_CODE));
}
