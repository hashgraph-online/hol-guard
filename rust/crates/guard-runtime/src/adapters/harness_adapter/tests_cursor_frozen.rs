//! Frozen Cursor launch and outage response contracts.
use super::{ask, bridge, run, write, Home};
use serde_json::{json, Map, Value};

#[test]
fn a_frozen_cursor_install_attests_the_launcher_natively() {
    let home = Home::new();
    let answer = run(&home, "install", bridge()).unwrap();
    let manifest: Value = serde_json::from_str(answer["manifest"].as_str().unwrap()).unwrap();
    let identity = &manifest["guard_cli_identity"];
    assert_eq!(identity["runtime"], "frozen-core");
    assert_eq!(identity["entry_point"], "hol-guard");
    let launcher = home.home().join("core").join("hol-guard-core");
    assert_eq!(identity["command"], json!([launcher]));
    assert_eq!(identity["interpreter"]["invocation_path"], json!(launcher));
    assert_eq!(
        identity["interpreter"]["target_sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
}

#[test]
fn frozen_cursor_prepares_the_bridge_reply_only_for_a_managed_script() {
    let home = Home::new();
    let script = home.home().join(".cursor/hooks/hol-guard-cursor-hook.py");
    write(&script, "raise SystemExit(79)\n");
    let mut fields = Map::new();
    fields.insert("script".into(), json!(script));
    let flag = crate::cursor_hook_bridge::EVENT_FLAG;
    for (args, code) in [
        (json!([flag, " After-MCP_Execution "]), 0),
        (json!([flag, "afterShellExecution"]), 0),
        (json!([flag, "beforeReadFile"]), 2),
        (json!(["unexpected", flag, "afterShellExecution"]), 2),
        (json!([flag]), 2),
        (json!([]), 2),
    ] {
        fields.insert("args".into(), args);
        let answer = ask(&home, "frozen_hook_script", &fields).unwrap();
        assert_eq!(answer["accepted"], true);
        let contract: Value = serde_json::from_str(include_str!(
            "../../../../../../src/codex_plugin_scanner/guard/contracts/hook-fail-closed-envelopes.v1.json"
        )).unwrap();
        assert_eq!(answer["transport"], contract["cursor_launch"]);
        assert_eq!(answer["replies"], contract["cursor_replies"]);
        assert_eq!(answer["completion"], contract["cursor_completion"]);
        let key = answer["unavailable"].as_str().unwrap();
        let reply = &contract["cursor_frozen"][key];
        let (stdout, status) =
            crate::cursor_hook_bridge_response::unavailable_output(if code == 0 {
                "afterShellExecution"
            } else {
                "beforeReadFile"
            });
        assert_eq!(reply, &json!([stdout, status]));
        assert_eq!(status, code);
    }
}

#[test]
fn cursor_rejects_a_missing_hook_script() {
    let home = Home::new();
    let missing = home
        .home()
        .join(".cursor")
        .join("hooks")
        .join("hol-guard-cursor-hook.py");
    let mut fields = Map::new();
    fields.insert("script".into(), json!(missing));
    let answer = ask(&home, "frozen_hook_script", &fields).unwrap();
    assert_eq!(answer, json!({"accepted": false}));
}

#[cfg(unix)]
#[test]
fn frozen_cursor_launcher_checks_relative_scripts_and_rejects_symlinks() {
    use std::os::unix::fs::symlink;
    use std::path::Path;

    let home = Home::new();
    let script = Path::new(".cursor/hooks/hol-guard-cursor-hook.py");
    write(&home.home().join(script), "raise SystemExit(79)\n");
    assert!(crate::harness_adapter::accepts_frozen_cursor_script(
        script,
        Some(&home.home())
    ));
    let alias = Path::new("linked/.cursor/hooks/hol-guard-cursor-hook.py");
    symlink(home.home(), home.home().join("linked")).unwrap();
    assert!(!crate::harness_adapter::accepts_frozen_cursor_script(
        alias,
        Some(&home.home())
    ));
}
