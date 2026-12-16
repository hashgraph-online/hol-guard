//! The connections route's protocol protection line (BPN-T055).

use super::*;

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
