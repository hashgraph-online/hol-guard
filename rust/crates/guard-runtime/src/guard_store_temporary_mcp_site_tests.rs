//! Site grants (BP-T060) over the recorded approval schema: a grant covers the
//! pending routine requests of the same driver identity on the same site, and
//! no request of another site, another driver or an unprofiled tool. The
//! source's identity must also be the driver's current one in the ledger
//! (BP-T065).

use std::path::Path;

use serde_json::{json, Value};

use super::{covered, grant, grant_with_expiry, pending, store_of, CATEGORY, SERVER};
use crate::browser_grant_scope::driver_identity_hash;

const SCHEMA: &str = "schema-text-example";

/// A filed playwright call of `tool`, before any driver identity is added.
fn call(tool: &str, schema: &str) -> Value {
    json!({
        "mcp_server_identity_hash": SERVER,
        "mcp_server_name": "playwright",
        "mcp_tool_name": tool,
        "mcp_schema_hash": schema,
    })
}

/// Records `tool` with `schema` in the ledger under `home`, as filing does,
/// and returns the hash its grants are filed under.
fn record(home: &Path, tool: &str, schema: &str) -> String {
    driver_identity_hash(home, &call(tool, schema)).expect("profiled tool")
}

/// The hash the ledger of a fresh store files the driver's grants under.
fn current() -> String {
    let scratch = tempfile::tempdir().expect("scratch home");
    record(scratch.path(), "browser_navigate", SCHEMA)
}

/// The store for `requests`, with the ledger holding the tools they name.
fn seeded(
    label: &str,
    requests: Vec<(&'static str, &'static str, &'static str, String)>,
) -> std::path::PathBuf {
    let home = store_of(label, requests);
    for tool in ["browser_navigate", "browser_snapshot"] {
        assert_eq!(record(&home, tool, SCHEMA), current());
    }
    home
}

fn site_intent(driver: Option<String>, origin: &str, intent: &str, category: &str) -> String {
    let tool = if intent == "browser.inspect" {
        "browser_snapshot"
    } else {
        "browser_navigate"
    };
    let mut filed = call(tool, SCHEMA);
    filed["intent"] = json!(intent);
    filed["risk_categories"] = json!([category]);
    filed["target_origin"] = json!(origin);
    if let Some(hash) = driver {
        filed["driver_identity_hash"] = json!(hash);
    }
    filed.to_string()
}

fn requests() -> Vec<(&'static str, &'static str, &'static str, String)> {
    let shop = "https://shop.example.test";
    let navigate = |driver, origin| site_intent(driver, origin, "browser.navigation", CATEGORY);
    vec![
        (
            "s-source",
            "codex",
            "require-reapproval",
            navigate(Some(current()), shop),
        ),
        (
            "s-other-tool",
            "codex",
            "require-reapproval",
            site_intent(
                Some(current()),
                shop,
                "browser.inspect",
                "browser_inspection",
            ),
        ),
        (
            "s-other-site",
            "codex",
            "require-reapproval",
            navigate(Some(current()), "https://mail.example.test"),
        ),
        (
            "s-schema-changed",
            "codex",
            "require-reapproval",
            navigate(Some("e".repeat(64)), shop),
        ),
        (
            "s-unprofiled",
            "codex",
            "require-reapproval",
            navigate(None, shop),
        ),
    ]
}

#[test]
fn a_site_grant_covers_another_profiled_tool_of_the_driver_on_that_site() {
    let home = seeded("site", requests());
    let reply = grant(&home, "s-source", "site").unwrap();
    assert_eq!(reply["result"]["resolved"], json!(true));
    assert_eq!(covered(&reply), ["s-other-tool"]);
    // Another site, a driver whose identity hash changed with its schema, and
    // a tool the profile does not map stay pending.
    assert_eq!(
        pending(&home),
        ["s-other-site", "s-schema-changed", "s-unprofiled"]
    );
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn a_site_category_grant_leaves_other_categories_on_the_site_pending() {
    let home = seeded("site-category", requests());
    let reply = grant(&home, "s-source", "site-category").unwrap();
    assert_eq!(covered(&reply), Vec::<String>::new());
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn a_site_grant_from_a_request_without_a_site_scope_covers_nothing_else() {
    let home = seeded("site-unscoped", requests());
    let reply = grant(&home, "s-unprofiled", "site").unwrap();
    assert_eq!(covered(&reply), Vec::<String>::new());
    let _ = std::fs::remove_dir_all(&home);
}

/// BP-T061: a navigation on the shop in session `session`, with `risks` and
/// any extra filed fields.
fn session_intent(session: char, risks: &[&str], extra: Value) -> String {
    let mut filed = call("browser_navigate", SCHEMA);
    filed["intent"] = json!("browser.navigation");
    filed["risk_categories"] = json!(risks);
    filed["target_origin"] = json!("https://shop.example.test");
    filed["driver_identity_hash"] = json!(current());
    filed["session_ref_digest"] = json!(session.to_string().repeat(64));
    for (key, value) in extra.as_object().expect("extra") {
        filed[key] = value.clone();
    }
    filed.to_string()
}

fn session_requests() -> Vec<(&'static str, &'static str, &'static str, String)> {
    let shared = [CATEGORY, "browser_shared_profile"];
    let row = |id, intent| (id, "codex", "require-reapproval", intent);
    vec![
        row("x-source", session_intent('5', &[CATEGORY], json!({}))),
        row("x-shared", session_intent('5', &shared, json!({}))),
        row(
            "x-shared-password",
            session_intent('5', &shared, json!({"element": {"is_password": true}})),
        ),
        row(
            "x-shared-transfer",
            session_intent(
                '5',
                &[CATEGORY, "browser_shared_profile", "browser_transfer"],
                json!({}),
            ),
        ),
        row(
            "x-secret-input",
            session_intent(
                '5',
                &[CATEGORY],
                json!({"input": {"preview_class": "looks_like_secret"}}),
            ),
        ),
        row(
            "x-other-session",
            session_intent('6', &[CATEGORY], json!({})),
        ),
    ]
}

#[test]
fn a_session_site_grant_covers_a_clean_shared_profile_call_in_that_session() {
    let home = seeded("session-site", session_requests());
    let reply = grant(&home, "x-source", "session-site").unwrap();
    assert_eq!(covered(&reply), ["x-shared"]);
    assert_eq!(
        pending(&home),
        [
            "x-other-session",
            "x-secret-input",
            "x-shared-password",
            "x-shared-transfer"
        ]
    );
    let _ = std::fs::remove_dir_all(&home);
}

/// Two cards wait behind a closed gate. Opening it for one leaves the other waiting for its own
/// site, and that card then offers the lasting site choice instead of the browser choice again.
#[test]
fn opening_your_own_browser_refreshes_the_cards_that_wait_for_a_site() {
    let own = |session, extra: Value| {
        let mut filed = json!({
            "profile_mode": "shared", "verb": "navigate", "own_browser_gate": "closed",
        });
        for (key, value) in extra.as_object().expect("extra") {
            filed[key] = value.clone();
        }
        session_intent(session, &[CATEGORY, "browser_shared_profile"], filed)
    };
    let other = json!({"target_origin": "https://news.example.test"});
    let row = |id, harness, intent| (id, harness, "require-reapproval", intent);
    for (target, session_opens) in [("own-browser-session", false), ("own-browser", true)] {
        let home = seeded(
            target,
            vec![
                row("g-source", "codex", own('5', json!({}))),
                row("g-other-site", "codex", own('5', other.clone())),
                row("g-other-session", "codex", own('6', other.clone())),
                row("g-other-agent", "cursor", own('5', other.clone())),
            ],
        );
        let reply = grant(&home, "g-source", target).unwrap();
        assert!(covered(&reply).is_empty(), "{target}");
        assert_eq!(
            pending(&home),
            ["g-other-agent", "g-other-session", "g-other-site"]
        );
        for (request_id, open) in [
            ("g-other-site", true),
            ("g-other-session", session_opens),
            ("g-other-agent", false),
        ] {
            let filed = filed_intent(&home, request_id);
            let gate = if open { "open" } else { "closed" };
            assert_eq!(filed["own_browser_gate"], gate, "{target} {request_id}");
            let offer = crate::temporary_mcp_grant::approval(Some(&filed)).expect("offer");
            let targets = offer["allowed_targets"].as_array().expect("targets");
            assert_eq!(targets.contains(&json!("site-verb")), open, "{request_id}");
            assert_eq!(
                targets.contains(&json!("own-browser")),
                !open,
                "{request_id}"
            );
        }
        let _ = std::fs::remove_dir_all(&home);
    }
}

fn filed_intent(home: &Path, request_id: &str) -> Value {
    let text: String = rusqlite::Connection::open(home.join("guard.db"))
        .unwrap()
        .query_row(
            "select browser_intent_json from approval_requests where request_id = ?1",
            [request_id],
            |row| row.get(0),
        )
        .unwrap();
    serde_json::from_str(&text).unwrap()
}

#[test]
fn a_site_grant_never_covers_a_shared_profile_call_or_an_unclean_surface() {
    let home = seeded("site-surface", session_requests());
    let reply = grant(&home, "x-source", "site").unwrap();
    assert_eq!(covered(&reply), ["x-other-session"]);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn a_legacy_grant_still_covers_only_routine_calls() {
    let home = seeded("legacy-surface", session_requests());
    let reply = grant(&home, "x-source", "server").unwrap();
    // The legacy targets keep today's rule: risks only, no surface check.
    assert_eq!(covered(&reply), ["x-other-session", "x-secret-input"]);
    let _ = std::fs::remove_dir_all(&home);
}

/// BP-T063: a durable "verb on site" allow covers the same verb in the same
/// profile mode on the site, in any session, and nothing else.
#[test]
fn a_durable_verb_site_allow_covers_the_same_verb_and_profile_only() {
    let own = |verb: &str, profile: &str| json!({"verb": verb, "profile_mode": profile});
    let row = |id, intent| (id, "codex", "require-reapproval", intent);
    let requests = vec![
        row(
            "v-source",
            session_intent('5', &[CATEGORY], own("navigate", "isolated")),
        ),
        row(
            "v-other-session",
            session_intent('6', &[CATEGORY], own("navigate", "isolated")),
        ),
        row(
            "v-other-verb",
            session_intent('5', &[CATEGORY], own("tab_control", "isolated")),
        ),
        row(
            "v-other-profile",
            session_intent('5', &[CATEGORY], own("navigate", "dedicated")),
        ),
        row("v-no-verb", session_intent('5', &[CATEGORY], json!({}))),
        row(
            "v-secret-input",
            session_intent(
                '5',
                &[CATEGORY],
                json!({
                    "verb": "navigate",
                    "profile_mode": "isolated",
                    "input": {"preview_class": "looks_like_secret"},
                }),
            ),
        ),
    ];
    let home = seeded("site-verb", requests);
    // Native selection gives the durable pick no expiry; the store keeps it so.
    let reply = grant_with_expiry(&home, "v-source", "site-verb", Value::Null).unwrap();
    assert_eq!(reply["result"]["resolved"], json!(true));
    assert_eq!(covered(&reply), ["v-other-session"]);
    let expiry: Option<String> = rusqlite::Connection::open(home.join("guard.db"))
        .unwrap()
        .query_row(
            "select expires_at from policy_decisions where artifact_id like '%:site-verb'",
            [],
            |found| found.get(0),
        )
        .unwrap();
    assert_eq!(expiry, None);
    assert_eq!(
        pending(&home),
        [
            "v-no-verb",
            "v-other-profile",
            "v-other-verb",
            "v-secret-input"
        ]
    );
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn own_browser_durable_site_grants_leave_other_pending_calls_to_the_live_gate() {
    let row = |id, intent| (id, "codex", "require-reapproval", intent);
    for profile in ["shared", "remote-debugging"] {
        let own = |session, filed_gate| {
            session_intent(
                session,
                &[CATEGORY, "browser_shared_profile"],
                json!({"verb": "navigate", "profile_mode": profile, "own_browser_gate": filed_gate}),
            )
        };
        let home = seeded(
            "own-durable-site",
            vec![
                row("v-source", own('5', "open")),
                row("v-closed-session", own('6', "closed")),
                row("v-filed-open", own('5', "open")),
            ],
        );
        let reply = grant_with_expiry(&home, "v-source", "site-verb", Value::Null).unwrap();
        assert_eq!(reply["result"]["resolved"], json!(true), "{profile}");
        assert!(covered(&reply).is_empty(), "{profile}");
        assert_eq!(
            pending(&home),
            ["v-closed-session", "v-filed-open"],
            "{profile}"
        );
        let _ = std::fs::remove_dir_all(&home);
    }
}

#[test]
fn a_site_grant_filed_under_a_retired_driver_identity_covers_nothing_else() {
    let home = seeded("site-retired", requests());
    // A changed schema for a seen tool moves the driver to a new identity.
    assert_ne!(
        record(&home, "browser_snapshot", "schema-text-changed"),
        current()
    );
    let reply = grant(&home, "s-source", "site").unwrap();
    assert_eq!(reply["result"]["resolved"], json!(true));
    assert_eq!(covered(&reply), Vec::<String>::new());
    let _ = std::fs::remove_dir_all(&home);
}
