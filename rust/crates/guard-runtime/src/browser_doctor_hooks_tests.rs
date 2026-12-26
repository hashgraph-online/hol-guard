use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde_json::{json, Value};

use super::check;
use crate::browser_driver_connect::{driver, Environment};

/// Whether the hook check passes for Playwright MCP connected as `playwright`.
fn covered(home: &Path, harness: &str) -> bool {
    let managed = home.join("managed-settings.json");
    let environment = Environment {
        claude_commands: false,
        home: home.to_path_buf(),
        variables: HashMap::from([(
            "HOL_GUARD_TEST_CLAUDE_MANAGED_SETTINGS".to_owned(),
            managed.to_string_lossy().into_owned(),
        )]),
    };
    let playwright = driver("browser.playwright-mcp").unwrap();
    let result = check(
        &environment,
        harness,
        playwright,
        &["playwright".to_owned()],
    );
    assert_eq!(result.ok, result.fix.is_none(), "{result:?}");
    result.ok
}

fn write(home: &Path, file: &str, text: &str) {
    let path = home.join(file);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn guard(harness: &str) -> Value {
    json!({"type": "command", "command": format!("hol-guard __guard-bounded-hook --harness {harness}")})
}

fn claude(settings: &Value) -> bool {
    let home = tempfile::tempdir().unwrap();
    write(home.path(), ".claude/settings.json", &settings.to_string());
    covered(home.path(), "claude-code")
}

#[test]
fn claude_code_needs_both_events_under_a_matcher_for_the_driver() {
    let group = |matcher: &str| json!([{"matcher": matcher, "hooks": [guard("claude-code")]}]);
    let both = |matcher: &str| json!({"hooks": {"PreToolUse": group(matcher), "PermissionRequest": group(matcher)}});
    for matcher in ["*", "", "Bash|mcp__.*", "mcp__playwright__.*"] {
        assert!(claude(&both(matcher)), "{matcher}");
    }
    for matcher in [
        "Bash",
        "mcp__other__.*",
        "mcp__playwright__browser_click",
        "mcp__",
        "(",
    ] {
        assert!(!claude(&both(matcher)), "{matcher}");
    }
    assert!(!claude(&json!({"hooks": {"PreToolUse": group("*")}})));
    assert!(!claude(
        &json!({"hooks": {"PostToolUse": group("*"), "Stop": group("*")}})
    ));
    let other = json!([{"matcher": "*", "hooks": [{"type": "command", "command": "./audit.sh"}]}]);
    assert!(!claude(
        &json!({"hooks": {"PreToolUse": other, "PermissionRequest": other}})
    ));
}

/// The organization's settings stand above the person's own.
#[test]
fn managed_settings_decide_whether_the_hooks_of_claude_code_run() {
    let hooks = json!([{"matcher": "*", "hooks": [guard("claude-code")]}]);
    let hooks = json!({"PreToolUse": hooks, "PermissionRequest": hooks});
    let on = json!({"hooks": hooks});
    let off = json!({"hooks": hooks, "disableAllHooks": true});
    let none = json!({});
    for (managed, own, runs) in [
        (json!({}), &on, true),
        (json!({}), &off, false),
        (json!({"disableAllHooks": true}), &on, false),
        (json!({"disableAllHooks": false}), &off, true),
        (json!({"allowManagedHooksOnly": true}), &on, false),
        (
            json!({"allowManagedHooksOnly": true, "hooks": hooks}),
            &none,
            true,
        ),
        (json!({"hooks": hooks}), &off, true),
    ] {
        let home = tempfile::tempdir().unwrap();
        write(home.path(), "managed-settings.json", &managed.to_string());
        write(home.path(), ".claude/settings.json", &own.to_string());
        assert_eq!(covered(home.path(), "claude-code"), runs, "{managed} {own}");
    }
}

#[test]
fn the_matcher_has_to_take_every_tool_of_the_driver() {
    let group = |matcher: &str| json!({"matcher": matcher, "hooks": [guard("claude-code")]});
    let both =
        |groups: Value| json!({"hooks": {"PreToolUse": groups, "PermissionRequest": groups}});
    let first = "mcp__playwright__browser_[a-m].*";
    let rest = "mcp__playwright__browser_[n-z].*";
    for some in ["mcp__playwright__browser_(navigate|click)", first, rest] {
        assert!(!claude(&both(json!([group(some)]))), "{some}");
    }
    // Two groups that take the tools between them.
    assert!(claude(&both(json!([group(first), group(rest)]))));
}

#[test]
fn a_handler_the_tool_does_not_wait_for_does_not_count() {
    for key in ["async", "asyncRewake"] {
        let settings = |background: bool| {
            let mut handler = guard("claude-code");
            handler[key] = json!(background);
            let groups = json!([{"matcher": "*", "hooks": [handler]}]);
            json!({"hooks": {"PreToolUse": groups, "PermissionRequest": groups}})
        };
        assert!(!claude(&settings(true)), "{key}");
        assert!(claude(&settings(false)), "{key}");
    }
}

#[test]
fn a_switch_that_turns_hooks_off_fails_the_check() {
    let group = json!([{"hooks": [guard("claude-code")]}]);
    let mut settings = json!({"hooks": {"PreToolUse": group, "PermissionRequest": group}});
    assert!(claude(&settings));
    settings["disableAllHooks"] = json!(true);
    assert!(!claude(&settings));

    let home = tempfile::tempdir().unwrap();
    let hooks =
        json!({"hooks": {"PreToolUse": [{"matcher": "mcp__.*", "hooks": [guard("codex")]}]}});
    write(home.path(), ".codex/hooks.json", &hooks.to_string());
    assert!(covered(home.path(), "codex"));
    write(
        home.path(),
        ".codex/config.toml",
        "[features]\nhooks = true\n",
    );
    assert!(covered(home.path(), "codex"));
    write(
        home.path(),
        ".codex/config.toml",
        "[features]\nhooks = false\n",
    );
    assert!(!covered(home.path(), "codex"));
}

#[test]
fn a_codex_handler_turned_off_by_its_state_does_not_count() {
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join(".codex").join("config.toml");
    let write_state = |place: &str, file: &Path| {
        let text = format!(
            "[[hooks.PreToolUse]]\nmatcher = \"Bash|mcp__.*\"\n\n[[hooks.PreToolUse.hooks]]\ntype = \"command\"\n\
             command = \"hol-guard __guard-bounded-hook --harness codex\"\n\n\
             [hooks.state.'{}:pre_tool_use:{place}']\nenabled = false\n",
            file.display()
        );
        write(home.path(), ".codex/config.toml", &text);
    };
    write_state("0:0", &config);
    assert!(!covered(home.path(), "codex"));
    // Another handler, or the same place in another file, leaves Guard's on.
    write_state("1:0", &config);
    assert!(covered(home.path(), "codex"));
    write_state("0:0", &home.path().join("elsewhere.toml"));
    assert!(covered(home.path(), "codex"));
}

#[test]
fn cursor_needs_the_event_it_raises_before_an_mcp_call() {
    let home = tempfile::tempdir().unwrap();
    let hooks =
        |event: &str| json!({"version": 1, "hooks": {event: [guard("cursor")]}}).to_string();
    write(
        home.path(),
        ".cursor/hooks.json",
        &hooks("beforeShellExecution"),
    );
    assert!(!covered(home.path(), "cursor"));
    write(
        home.path(),
        ".cursor/hooks.json",
        &hooks("beforeMCPExecution"),
    );
    assert!(covered(home.path(), "cursor"));
    // The command Guard's own setup writes today.
    let native = json!({
        "command": "/guard/native/hol-guard-runtime cursor-hook-bridge --descriptor /home/hooks/guard.v1.json",
        "failClosed": true,
    });
    let hooks = json!({"version": 1, "hooks": {"beforeMCPExecution": [native]}});
    write(home.path(), ".cursor/hooks.json", &hooks.to_string());
    assert!(covered(home.path(), "cursor"));
}
