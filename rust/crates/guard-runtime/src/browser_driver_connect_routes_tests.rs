use std::collections::HashMap;
use std::fs;

use serde_json::{json, Value};

use super::{
    answer, connections_with, owns, ConnectContext, CONNECT, CONNECTIONS, CONNECT_PREVIEW, UPDATES,
};
use crate::browser_driver_connect::Environment;
use crate::daemon_route_paths::browser_connect_session_allowed;
use crate::provider_integration_proof::ProofLedger;

struct Rig {
    home: tempfile::TempDir,
    environment: Environment,
    ledger: ProofLedger,
    /// What the fake public registry answers.
    registry: Option<serde_json::Map<String, Value>>,
}

impl Rig {
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        let environment = Environment {
            home: home.path().to_path_buf(),
            variables: HashMap::new(),
        };
        Self {
            home,
            environment,
            ledger: ProofLedger::new(),
            registry: None,
        }
    }

    fn call(&mut self, path: &str, body: &Value) -> (u16, Value) {
        let guard_home = self.home.path().join("guard");
        let context = ConnectContext {
            environment: Some(&self.environment),
            guard_home: &guard_home,
            now_ms: 1_000,
            registry: &|_| self.registry.clone(),
        };
        let reply = answer(
            &mut self.ledger,
            &context,
            path,
            body.to_string().as_bytes(),
        );
        (reply.status, reply.body)
    }
}

#[test]
fn owns_only_the_connect_routes() {
    assert!(owns("GET", CONNECTIONS));
    assert!(owns("GET", UPDATES));
    assert!(owns("POST", CONNECT_PREVIEW));
    assert!(owns("POST", CONNECT));
    assert!(!owns("GET", CONNECT));
    assert!(!owns("POST", "/v1/browser/drivers"));
}

#[test]
fn preview_then_confirm_writes_the_entry_once() {
    let mut rig = Rig::new();
    let target = json!({"driver": "browser.playwright-mcp", "harness": "codex"});
    let (status, preview) = rig.call(CONNECT_PREVIEW, &target);
    assert_eq!(status, 200, "{preview}");
    assert_eq!(preview["action"], "create_file");
    assert_eq!(preview["restart_required"], true);
    let proof = preview["challenge"].as_str().unwrap().to_owned();
    let mut confirm = target.clone();
    confirm["proof"] = json!(proof);
    confirm["before_sha256"] = Value::Null;
    let (status, done) = rig.call(CONNECT, &confirm);
    assert_eq!(status, 200, "{done}");
    assert_eq!(done["written"], true);
    let written = fs::read_to_string(rig.home.path().join(".codex/config.toml")).unwrap();
    assert!(written.contains("[mcp_servers.playwright]"), "{written}");
    // The challenge is spent.
    let (status, _) = rig.call(CONNECT, &confirm);
    assert_eq!(status, 403);
    let (_, rows) = rig.call(CONNECTIONS, &json!({}));
    let connected: Vec<&Value> = rows["connections"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["connected"] == true)
        .collect();
    assert_eq!(connected.len(), 1);
    assert_eq!(connected[0]["harness"], "codex");
}

#[test]
fn a_preview_the_person_does_not_confirm_writes_nothing() {
    let mut rig = Rig::new();
    let target = json!({"driver": "playwright", "harness": "codex"});
    let (status, preview) = rig.call(CONNECT_PREVIEW, &target);
    assert_eq!(status, 200, "{preview}");
    assert!(preview["challenge"].is_string());
    let config = rig.home.path().join(".codex/config.toml");
    assert!(!config.exists());
    // Declining sends nothing back, and a confirm without the page's
    // challenge is refused.
    let mut forged = target.clone();
    forged["proof"] = json!("not-the-page-challenge");
    forged["before_sha256"] = Value::Null;
    let (status, _) = rig.call(CONNECT, &forged);
    assert_eq!(status, 403);
    assert!(!config.exists());
}

#[test]
fn a_challenge_for_one_harness_does_not_connect_another() {
    let mut rig = Rig::new();
    let (_, preview) = rig.call(
        CONNECT_PREVIEW,
        &json!({"driver": "playwright", "harness": "cursor"}),
    );
    let confirm = json!({
        "driver": "playwright",
        "harness": "claude-code",
        "proof": preview["challenge"],
        "before_sha256": null,
    });
    let (status, _) = rig.call(CONNECT, &confirm);
    assert_eq!(status, 403);
    assert!(!rig.home.path().join(".claude.json").exists());
}

#[test]
fn a_file_changed_since_the_preview_spends_the_challenge() {
    let mut rig = Rig::new();
    let target = json!({"driver": "playwright", "harness": "claude-code"});
    let (_, preview) = rig.call(CONNECT_PREVIEW, &target);
    fs::write(
        rig.home.path().join(".claude.json"),
        "{\"theme\": \"dark\"}",
    )
    .unwrap();
    let mut confirm = target.clone();
    confirm["proof"] = preview["challenge"].clone();
    confirm["before_sha256"] = Value::Null;
    let (status, body) = rig.call(CONNECT, &confirm);
    assert_eq!(
        (status, body["error"].as_str()),
        (409, Some("settings_changed"))
    );
    let text = fs::read_to_string(rig.home.path().join(".claude.json")).unwrap();
    assert_eq!(text, "{\"theme\": \"dark\"}");
}

#[test]
fn a_connected_driver_previews_without_a_challenge() {
    let mut rig = Rig::new();
    fs::write(
        rig.home.path().join(".claude.json"),
        r#"{"mcpServers": {"pw": {"command": "npx", "args": ["@playwright/mcp@0.0.40"]}}}"#,
    )
    .unwrap();
    let (status, preview) = rig.call(
        CONNECT_PREVIEW,
        &json!({"driver": "playwright", "harness": "claude-code"}),
    );
    assert_eq!(status, 200);
    assert_eq!(preview["action"], "already_connected");
    assert_eq!(preview["connected_as"], json!(["pw"]));
    assert_eq!(preview["challenge"], Value::Null);
}

#[test]
fn an_entry_pinned_by_hand_is_recorded_after_one_confirmation() {
    let mut rig = Rig::new();
    let guard_home = rig.home.path().join("guard");
    fs::create_dir_all(&guard_home).unwrap();
    rusqlite::Connection::open(guard_home.join("guard.db"))
        .unwrap()
        .execute_batch(
            "CREATE TABLE sync_state (state_key TEXT PRIMARY KEY, payload_json TEXT NOT NULL, \
             updated_at TEXT NOT NULL);",
        )
        .unwrap();
    let settings =
        r#"{"mcpServers": {"pw": {"command": "npx", "args": ["-y", "@playwright/mcp@0.0.86"]}}}"#;
    fs::write(rig.home.path().join(".claude.json"), settings).unwrap();
    let target = json!({"driver": "playwright", "harness": "claude-code"});
    let (status, preview) = rig.call(CONNECT_PREVIEW, &target);
    assert_eq!(status, 200, "{preview}");
    assert_eq!(preview["action"], "already_connected");
    assert_eq!(preview["records_only"], true);
    let mut confirm = target.clone();
    confirm["proof"] = preview["challenge"].clone();
    confirm["before_sha256"] = preview["before_sha256"].clone();
    let (status, done) = rig.call(CONNECT, &confirm);
    assert_eq!(status, 200, "{done}");
    assert_eq!(done["written"], false);
    assert_eq!(done["driver_recorded"], true);
    assert_eq!(
        fs::read_to_string(rig.home.path().join(".claude.json")).unwrap(),
        settings
    );
    // Once recorded, there is nothing left to confirm.
    let (_, again) = rig.call(CONNECT_PREVIEW, &target);
    assert_eq!(again["records_only"], false);
    assert_eq!(again["challenge"], Value::Null);
}

#[test]
fn an_installed_driver_program_is_not_offered_a_record_only_confirmation() {
    let mut rig = Rig::new();
    let settings = r#"{"mcpServers": {"pw": {"command": "/opt/bin/mcp-server-playwright"}}}"#;
    fs::write(rig.home.path().join(".claude.json"), settings).unwrap();
    let (status, preview) = rig.call(
        CONNECT_PREVIEW,
        &json!({"driver": "playwright", "harness": "claude-code"}),
    );
    assert_eq!(status, 200, "{preview}");
    assert_eq!(preview["action"], "already_connected");
    assert_eq!(preview["records_only"], false);
    assert_eq!(preview["challenge"], Value::Null);
}

#[test]
fn a_record_only_confirmation_reports_a_store_it_cannot_write() {
    let mut rig = Rig::new();
    let guard_home = rig.home.path().join("guard");
    fs::create_dir_all(&guard_home).unwrap();
    rusqlite::Connection::open(guard_home.join("guard.db"))
        .unwrap()
        .execute_batch(
            "CREATE TABLE sync_state (state_key TEXT PRIMARY KEY, payload_json TEXT NOT NULL, \
             updated_at TEXT NOT NULL);",
        )
        .unwrap();
    let settings =
        r#"{"mcpServers": {"pw": {"command": "npx", "args": ["-y", "@playwright/mcp@0.0.86"]}}}"#;
    fs::write(rig.home.path().join(".claude.json"), settings).unwrap();
    let target = json!({"driver": "playwright", "harness": "claude-code"});
    let (_, preview) = rig.call(CONNECT_PREVIEW, &target);
    assert_eq!(preview["records_only"], true, "{preview}");
    // The store goes away between the preview and the confirmation.
    fs::remove_file(guard_home.join("guard.db")).unwrap();
    fs::create_dir(guard_home.join("guard.db")).unwrap();
    let mut confirm = target.clone();
    confirm["proof"] = preview["challenge"].clone();
    confirm["before_sha256"] = preview["before_sha256"].clone();
    let (status, refused) = rig.call(CONNECT, &confirm);
    assert_eq!(status, 503, "{refused}");
    assert_eq!(refused["error"], "driver_not_recorded");
}

#[test]
fn malformed_requests_are_refused() {
    let mut rig = Rig::new();
    let (status, _) = rig.call(CONNECT_PREVIEW, &json!({"driver": "playwright"}));
    assert_eq!(status, 400);
    let (status, body) = rig.call(
        CONNECT_PREVIEW,
        &json!({"driver": "selenium", "harness": "codex"}),
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("driver_unknown"))
    );
    let (status, _) = rig.call(
        CONNECT,
        &json!({"driver": "playwright", "harness": "codex", "before_sha256": "short", "proof": "x"}),
    );
    assert_eq!(status, 400);
}

#[test]
fn a_connect_link_session_reaches_only_the_connect_page() {
    for (method, path) in [
        ("GET", "/v1/browser/drivers"),
        ("GET", CONNECTIONS),
        ("POST", CONNECT_PREVIEW),
        ("POST", CONNECT),
        ("GET", "/v1/runtime"),
    ] {
        assert!(browser_connect_session_allowed(method, path), "{path}");
    }
    for (method, path) in [
        ("POST", "/v1/requests/req-1/approve"),
        ("POST", "/v1/policy/decisions"),
        ("POST", "/v1/browser/sites/block"),
        ("GET", "/v1/browser/grants"),
        ("POST", "/v1/extension-controls/recover-authority"),
    ] {
        assert!(!browser_connect_session_allowed(method, path), "{path}");
    }
}

/// A Guard store, so connecting records the pinned version.
fn with_store(rig: &Rig) {
    let guard_home = rig.home.path().join("guard");
    fs::create_dir_all(&guard_home).unwrap();
    rusqlite::Connection::open(guard_home.join("guard.db"))
        .unwrap()
        .execute_batch(
            "CREATE TABLE sync_state (state_key TEXT PRIMARY KEY, payload_json TEXT NOT NULL, \
             updated_at TEXT NOT NULL);",
        )
        .unwrap();
}

/// A registry with the shipped Playwright version and a newer one published
/// well past the cool-down by `publisher`.
fn registry_with_newer(publisher: &str) -> serde_json::Map<String, Value> {
    let shipped = crate::browser_driver_connect::driver("playwright").unwrap();
    let release = |name: &str, integrity: &str| json!({"_npmUser": {"name": name}, "dist": {"integrity": integrity}});
    let mut versions = serde_json::Map::new();
    versions.insert(
        shipped.version().to_owned(),
        release("maintainer", shipped.integrity()),
    );
    versions.insert("99.0.0".to_owned(), release(publisher, "sha512-newer"));
    let mut time = serde_json::Map::new();
    time.insert(shipped.version().to_owned(), json!("2026-01-01T00:00:00Z"));
    time.insert("99.0.0".to_owned(), json!("2026-02-01T00:00:00Z"));
    let document = json!({"versions": versions, "time": time});
    document.as_object().cloned().unwrap()
}

fn confirmed(rig: &mut Rig, target: &Value) -> Value {
    let (status, preview) = rig.call(CONNECT_PREVIEW, target);
    assert_eq!(status, 200, "{preview}");
    let mut confirm = target.clone();
    confirm["proof"] = preview["challenge"].clone();
    confirm["before_sha256"] = preview["before_sha256"].clone();
    let (status, done) = rig.call(CONNECT, &confirm);
    assert_eq!(status, 200, "{done}");
    preview
}

#[test]
fn an_offered_update_re_pins_only_after_the_person_confirms() {
    let mut rig = Rig::new();
    with_store(&rig);
    let shipped = json!({"driver": "playwright", "harness": "codex"});
    confirmed(&mut rig, &shipped);
    rig.registry = Some(registry_with_newer("maintainer"));
    let (status, updates) = rig.call(UPDATES, &json!({}));
    assert_eq!(status, 200, "{updates}");
    let row = &updates["updates"][0];
    assert_eq!(row["driver"], "browser.playwright-mcp");
    assert_eq!(row["update"]["state"], "available", "{updates}");
    assert_eq!(row["update"]["version"], "99.0.0");
    assert_eq!(row["harnesses"], json!(["codex"]), "{updates}");
    // The check never moves the pin.
    let config = rig.home.path().join(".codex/config.toml");
    assert!(!fs::read_to_string(&config).unwrap().contains("99.0.0"));

    let pinned = json!({"driver": "playwright", "harness": "codex", "version": "99.0.0"});
    let preview = confirmed(&mut rig, &pinned);
    assert_eq!(preview["action"], "repin", "{preview}");
    assert_eq!(preview["pin"]["version"], "99.0.0");
    assert_eq!(preview["pin"]["integrity"], "sha512-newer");
    let written = fs::read_to_string(&config).unwrap();
    assert!(written.contains("@playwright/mcp@99.0.0"), "{written}");
    assert!(!written.contains("@0.0.86"), "{written}");
    let (_, updates) = rig.call(UPDATES, &json!({}));
    assert_eq!(updates["updates"][0]["pinned_version"], "99.0.0");
    assert_eq!(updates["updates"][0]["update"]["state"], "current");
}

#[test]
fn a_challenge_for_one_version_does_not_pin_another() {
    let mut rig = Rig::new();
    rig.registry = Some(registry_with_newer("maintainer"));
    let pinned = json!({"driver": "playwright", "harness": "codex", "version": "99.0.0"});
    let (_, preview) = rig.call(CONNECT_PREVIEW, &pinned);
    let confirm = json!({
        "driver": "playwright",
        "harness": "codex",
        "proof": preview["challenge"],
        "before_sha256": null,
    });
    let (status, _) = rig.call(CONNECT, &confirm);
    assert_eq!(status, 403);
    assert!(!rig.home.path().join(".codex/config.toml").exists());
}

#[test]
fn a_hand_pin_from_another_publisher_says_so_on_the_card() {
    let mut rig = Rig::new();
    rig.registry = Some(registry_with_newer("someone-else"));
    let pinned = json!({"driver": "playwright", "harness": "codex", "version": "99.0.0"});
    let (status, preview) = rig.call(CONNECT_PREVIEW, &pinned);
    assert_eq!(status, 200, "{preview}");
    assert_eq!(preview["pin"]["same_publisher"], false);
    let warnings = preview["pin"]["warnings"].to_string();
    assert!(warnings.contains("different npm account"), "{warnings}");
    let (status, refused) = rig.call(
        CONNECT_PREVIEW,
        &json!({"driver": "playwright", "harness": "codex", "version": "latest"}),
    );
    assert_eq!(status, 400);
    assert_eq!(refused["error"], "version_invalid", "{refused}");
}

#[test]
fn a_tool_still_running_the_old_server_is_told_to_restart() {
    let rig = Rig::new();
    let args = crate::browser_driver_connect::driver("browser.playwright-mcp")
        .unwrap()
        .args();
    let settings = json!({"mcpServers": {"playwright": {"command": "npx", "args": args}}});
    fs::write(rig.home.path().join(".claude.json"), settings.to_string()).unwrap();
    let words = |line: &str| line.split(' ').map(str::to_owned).collect();
    let old = [
        crate::browser_driver_running::Proc {
            pid: 10,
            parent: None,
            argv: words("claude"),
        },
        crate::browser_driver_running::Proc {
            pid: 11,
            parent: Some(10),
            argv: words("npx -y @playwright/mcp@0.0.70"),
        },
    ];
    let reply = connections_with(&rig.environment, &old);
    let rows = reply.body["connections"].as_array().unwrap();
    let claude = rows
        .iter()
        .find(|row| row["harness"] == "claude-code" && row["driver"] == "browser.playwright-mcp")
        .unwrap();
    assert_eq!(claude["restart"]["restart_required"], true);
    assert!(rows
        .iter()
        .filter(|row| row["harness"] != "claude-code")
        .all(|row| row["restart"].is_null()));
}
