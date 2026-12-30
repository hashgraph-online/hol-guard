//! `live_hook_verification`: one verdict per active managed install.

use std::fs;

use serde_json::{json, Value};

use super::super::dispatch;
use super::Home;

fn verified(home: &Home, installs: Value) -> Value {
    let request = json!({
        "op": "live_hook_verification",
        "context": home.context(json!({"PATH": ""})),
        "managed_installs": installs,
    });
    dispatch(&request).unwrap()["verified"].clone()
}

fn bound_manifest(home: &Home) -> (std::path::PathBuf, Value) {
    let config = home.home().join("settings.json");
    fs::write(&config, "{}").unwrap();
    let request = json!({
        "op": "proof_bind",
        "context": home.context(json!({})),
        "manifest": {"config_path": config},
    });
    let bound = dispatch(&request).unwrap();
    let proof: Value = serde_json::from_str(bound["proof"].as_str().unwrap()).unwrap();
    (config, json!({"protection_artifact_proof": proof}))
}

#[test]
fn an_install_that_is_inactive_or_unnamed_is_left_out() {
    let home = Home::new();
    let answer = verified(
        &home,
        json!([
            {"harness": "gemini", "active": false, "manifest": {}},
            {"harness": 7, "active": true, "manifest": {}},
            {"active": true, "manifest": {}},
            {"harness": "pi", "manifest": {}},
        ]),
    );
    assert_eq!(answer, json!({}));
}

#[test]
fn another_harness_is_verified_by_its_recorded_artifact_proof() {
    let home = Home::new();
    let (config, manifest) = bound_manifest(&home);
    let installs = json!([{"harness": "gemini", "active": true, "manifest": manifest}]);
    assert_eq!(verified(&home, installs.clone()), json!({"gemini": true}));
    fs::write(&config, "{\"x\": 1}").unwrap();
    assert_eq!(verified(&home, installs), json!({"gemini": false}));
}

#[test]
fn another_harness_without_a_proof_is_not_verified() {
    let home = Home::new();
    let answer = verified(
        &home,
        json!([{"harness": "gemini", "active": true, "manifest": {}}]),
    );
    assert_eq!(answer, json!({"gemini": false}));
}

#[test]
fn codex_that_cannot_be_read_is_not_verified() {
    let home = Home::new();
    let answer = verified(&home, json!([{"harness": "codex", "active": true}]));
    assert_eq!(answer, json!({"codex": false}));
}

#[test]
fn managed_installs_must_be_a_list() {
    let home = Home::new();
    let request = json!({
        "op": "live_hook_verification",
        "context": home.context(json!({})),
        "managed_installs": "gemini",
    });
    assert!(dispatch(&request).is_err());
}

#[test]
fn claude_code_tolerates_unrelated_settings_edits_but_still_catches_broken_hooks_or_shims() {
    let home = Home::new();
    let claude_dir = home.home().join(".claude");
    let settings = claude_dir.join("settings.json");
    let shim = home.guard().join("claude-shim");
    fs::create_dir_all(&claude_dir).unwrap();
    fs::create_dir_all(home.guard()).unwrap();
    fs::write(&shim, "original-shim").unwrap();

    let contract = crate::claude_session_start_contract::contract().unwrap();
    let matcher = contract
        .runtime_groups
        .iter()
        .find(|group| group.event == "PreToolUse")
        .and_then(|group| group.matcher.as_deref())
        .unwrap_or_default();
    let guard_entry = json!({
        "matcher": matcher,
        "hooks": [{
            "type": "command",
            "command": "hol-guard-runtime",
            "args": ["claude-hook-bridge", "HOL_GUARD_CLAUDE_DAEMON_HOOK", "{}"],
        }],
    });
    let initial = json!({
        "hooks": {
            "PreToolUse": [guard_entry],
            "PermissionRequest": [guard_entry],
        },
    });
    fs::write(&settings, serde_json::to_string(&initial).unwrap()).unwrap();

    let bound = dispatch(&json!({
        "op": "proof_bind",
        "context": home.context(json!({})),
        "manifest": {"config_path": settings, "shim_path": shim},
    }))
    .unwrap();
    let proof: Value = serde_json::from_str(bound["proof"].as_str().unwrap()).unwrap();
    let installs = json!([{
        "harness": "claude-code",
        "active": true,
        "manifest": {"protection_artifact_proof": proof},
    }]);

    // Unrelated user setting edit still passes.
    let mut edited = initial.clone();
    edited["theme"] = json!("dark");
    fs::write(&settings, serde_json::to_string(&edited).unwrap()).unwrap();
    assert_eq!(
        verified(&home, installs.clone()),
        json!({"claude-code": true})
    );

    // disableAllHooks: true fails.
    let mut disabled = edited.clone();
    disabled["disableAllHooks"] = json!(true);
    fs::write(&settings, serde_json::to_string(&disabled).unwrap()).unwrap();
    assert_eq!(
        verified(&home, installs.clone()),
        json!({"claude-code": false})
    );

    // Missing required event fails.
    let mut missing = edited.clone();
    missing["hooks"]
        .as_object_mut()
        .unwrap()
        .remove("PermissionRequest");
    fs::write(&settings, serde_json::to_string(&missing).unwrap()).unwrap();
    assert_eq!(
        verified(&home, installs.clone()),
        json!({"claude-code": false})
    );

    // Malformed JSON fails.
    fs::write(&settings, "{not json").unwrap();
    assert_eq!(
        verified(&home, installs.clone()),
        json!({"claude-code": false})
    );

    // Restoring settings passes again, until a Guard-only shim file is altered.
    fs::write(&settings, serde_json::to_string(&edited).unwrap()).unwrap();
    assert_eq!(
        verified(&home, installs.clone()),
        json!({"claude-code": true})
    );
    fs::write(&shim, "tampered-shim").unwrap();
    assert_eq!(verified(&home, installs), json!({"claude-code": false}));
}
