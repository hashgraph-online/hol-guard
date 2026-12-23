//! The connections route's restart notice (BPN-T023).

use super::*;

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
            cwd: None,
        },
        crate::browser_driver_running::Proc {
            pid: 11,
            parent: Some(10),
            argv: words("npx -y @playwright/mcp@0.0.70"),
            cwd: None,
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
