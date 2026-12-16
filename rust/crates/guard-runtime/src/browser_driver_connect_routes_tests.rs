use std::collections::HashMap;
use std::fs;

use serde_json::{json, Value};

use super::{answer, owns, ConnectContext, CONNECT, CONNECTIONS, CONNECT_PREVIEW};
use crate::browser_driver_connect::Environment;
use crate::daemon_route_paths::browser_connect_session_allowed;
use crate::provider_integration_proof::ProofLedger;

struct Rig {
    home: tempfile::TempDir,
    environment: Environment,
    ledger: ProofLedger,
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
        }
    }

    fn call(&mut self, path: &str, body: &Value) -> (u16, Value) {
        let guard_home = self.home.path().join("guard");
        let context = ConnectContext {
            environment: Some(&self.environment),
            guard_home: &guard_home,
            now_ms: 1_000,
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

#[test]
fn connections_say_whether_the_protocol_is_protected() {
    let mut rig = Rig::new();
    let playwright = crate::browser_driver_connect::driver("playwright").unwrap();
    let row = |rows: &Value, harness: &str| {
        rows["connections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["driver"] == playwright.id && row["harness"] == harness)
            .unwrap()
            .clone()
    };
    let (_, rows) = rig.call(CONNECTIONS, &json!({}));
    assert_eq!(row(&rows, "codex")["protocol_protection"], Value::Null);

    let entry =
        json!({"mcpServers": {"playwright": {"command": "npx", "args": playwright.args()}}});
    let cursor = rig.home.path().join(".cursor");
    fs::create_dir_all(&cursor).unwrap();
    fs::write(cursor.join("mcp.json"), entry.to_string()).unwrap();
    fs::write(rig.home.path().join(".claude.json"), entry.to_string()).unwrap();
    let (_, rows) = rig.call(CONNECTIONS, &json!({}));
    let direct = row(&rows, "cursor");
    assert_eq!(direct["connected"], true, "{direct}");
    assert_eq!(direct["protocol_protection"]["state"], "off", "{direct}");
    let claude = row(&rows, "claude-code");
    assert_eq!(
        claude["protocol_protection"]["state"], "not_available",
        "{claude}"
    );

    let own = std::env::current_exe().unwrap();
    let mut args = vec![
        "mcp-relay".to_owned(),
        "python3".to_owned(),
        "-m".to_owned(),
        "codex_plugin_scanner.cli".to_owned(),
        "guard".to_owned(),
        "cursor-mcp-proxy".to_owned(),
        "--guard-home=/guard".to_owned(),
        "--server-name=playwright".to_owned(),
        "--config-path=/mcp.json".to_owned(),
        "--command=npx".to_owned(),
    ];
    args.extend(playwright.args().iter().map(|arg| format!("--arg={arg}")));
    let wrapped =
        json!({"mcpServers": {"playwright": {"command": own.to_str().unwrap(), "args": args}}});
    fs::write(cursor.join("mcp.json"), wrapped.to_string()).unwrap();
    let (_, rows) = rig.call(CONNECTIONS, &json!({}));
    let relayed = row(&rows, "cursor");
    // A wrapped entry is the same connected driver, not a conflict.
    assert_eq!(relayed["action"], "already_connected", "{relayed}");
    let chrome = crate::browser_driver_connect::chrome_installed(&rig.environment);
    let expected = if chrome { "on" } else { "off" };
    assert_eq!(
        relayed["protocol_protection"]["state"], expected,
        "{relayed}"
    );
}
