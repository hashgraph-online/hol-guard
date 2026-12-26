use std::fs;

use super::super::{run_command, SCHEMA};
use super::*;

fn claude_hook_fixture(settings: &Path) -> String {
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    let original = json!({
        "hooks": {
            "PreToolUse": [{
                "hooks": [{"type": "command", "command": "hol-guard hook --harness claude-code"}],
            }],
        },
    })
    .to_string();
    fs::write(settings, &original).unwrap();
    original
}

#[test]
fn post_state_requires_a_complete_fresh_roster_without_mutating_files() {
    let temp = tempfile::tempdir().unwrap();
    let settings = temp.path().join(".claude").join("settings.json");
    let scan = |harnesses: &[&str], active: &[&str]| -> Value {
        let request = json!({
            "schema": SCHEMA, "op": "post-state",
            "plan": {"home": temp.path(), "harnesses": harnesses, "active": active},
        });
        serde_json::from_slice(&run_command(request.to_string().as_bytes()).unwrap()).unwrap()
    };
    let roster = ["claude-code"];
    assert_eq!(scan(&[], &[])["clean"], false);
    assert_eq!(scan(&roster, &roster)["clean"], false);
    let original = claude_hook_fixture(&settings);
    let remaining = scan(&roster, &[]);
    assert_eq!(remaining["clean"], false);
    assert_eq!(remaining["remaining_harnesses"][0]["hook_count"], 1);
    assert_eq!(fs::read_to_string(&settings).unwrap(), original);
    fs::write(&settings, "{").unwrap();
    let failed = scan(&roster, &[]);
    assert_eq!(failed["clean"], false);
    assert_eq!(
        failed["remaining_harnesses"][0]["reasons"],
        json!(["hook_scan_unavailable"])
    );
    fs::write(&settings, "{}").unwrap();
    assert_eq!(
        scan(&roster, &[]),
        json!({"clean": true, "remaining_harnesses": []})
    );
}

#[test]
fn the_plan_keeps_roster_order_and_does_not_edit_hook_files() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let settings = root.join(".claude").join("settings.json");
    let original = claude_hook_fixture(&settings);
    let request = json!({
        "schema": SCHEMA,
        "op": "plan",
        "plan": {
            "home": root,
            "harnesses": ["grok", "claude-code", "muse"],
            "active": ["grok", "claude-code"],
        },
    })
    .to_string();
    let bytes = run_command(request.as_bytes()).unwrap();
    let mut result: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(result["clean"], false);
    // Compared as a path: Windows answers a declared `/` between two `\`.
    let found = result["plans"][1]["files_with_hooks"][0].take();
    assert_eq!(Path::new(found.as_str().unwrap()), settings);
    assert_eq!(
        result["plans"],
        json!([
            {"harness": "grok", "reasons": ["managed_install"], "files_with_hooks": [], "hook_count": 0},
            {"harness": "claude-code", "reasons": ["managed_install", "hooks_in_config"],
                "files_with_hooks": [null], "hook_count": 1},
        ]),
    );
    assert_eq!(fs::read_to_string(settings).unwrap(), original);
}

#[test]
fn report_counts_remaining_hooks_and_adapter_errors_without_editing() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let settings = root.join(".claude").join("settings.json");
    let original = claude_hook_fixture(&settings);
    let mut request = json!({
        "schema": SCHEMA,
        "op": "report",
        "report": {
            "home": root,
            "outcomes": [
                {"harness": "grok", "hook_count": 1, "adapter_uninstall": "error"},
                {"harness": "claude-code", "hook_count": 2, "adapter_uninstall": "ok"},
            ],
        },
    });
    let run = |request: &Value| -> Value {
        let bytes = run_command(request.to_string().as_bytes()).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    };
    assert_eq!(
        run(&request),
        json!({
            "status": "partial",
            "removed_hook_count": 2,
            "affected_harness_count": 1,
            "remaining": [{"harness": "claude-code", "path": settings, "hook_count": 1}],
        }),
    );
    assert_eq!(fs::read_to_string(&settings).unwrap(), original);

    fs::write(&settings, "{}").unwrap();
    let partial = run(&request);
    assert_eq!(partial["status"], "partial");
    assert_eq!(partial["remaining"], json!([]));
    request["report"]["outcomes"][0]["adapter_uninstall"] = json!("ok");
    assert_eq!(run(&request)["status"], "removed");

    fs::write(settings, "{ malformed").unwrap();
    assert_eq!(
        run_command(request.to_string().as_bytes()).unwrap_err(),
        "hook_removal_report_scan_unavailable"
    );
}

#[test]
fn full_report_keeps_confirmed_copies_and_conservatively_reports_an_unreadable_config() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let settings = home.join(".claude").join("settings.json");
    let original = claude_hook_fixture(&settings);
    let directory = home.join("backups").join("hook-removal-20261211T120000Z");
    fs::create_dir_all(&directory).unwrap();
    let kept = directory.join("known.json");
    let missing = directory.join("lost.json");
    fs::write(&kept, &original).unwrap();
    let mut request = json!({
        "schema": SCHEMA,
        "op": "report",
        "report": {
            "home": home,
            "outcomes": [
                {"harness": "claude-code", "hook_count": 2, "adapter_uninstall": "ok"},
                {"harness": "codex", "hook_count": 1, "adapter_uninstall": "error"},
            ],
            "full": {
                "harnesses": [
                    {"harness": "claude-code", "adapter_uninstall": "ok", "reasons": ["managed_install"]},
                    {"harness": "codex", "adapter_uninstall": "error", "sweep_errors": ["runtime_unavailable"]},
                ],
                "backup_dir": directory,
                "backups": [
                    {"harness": "claude-code", "original_path": settings, "backup_path": kept},
                    {"harness": "codex", "original_path": home.join("lost.json"), "backup_path": missing},
                ],
                "retain_existing": true,
            },
        },
    });
    let run = |request: &Value| -> Value {
        serde_json::from_slice(&run_command(request.to_string().as_bytes()).unwrap()).unwrap()
    };
    let result = run(&request);
    assert_eq!(result["status"], "partial");
    assert_eq!(result["dry_run"], false);
    assert_eq!(result["affected_harness_count"], 1);
    assert_eq!(result["removed_hook_count"], 2);
    assert_eq!(result["harnesses"], request["report"]["full"]["harnesses"]);
    assert_eq!(
        result["backups"],
        json!([request["report"]["full"]["backups"][0]])
    );
    assert_eq!(result["remaining"][0]["path"], json!(settings));
    assert_eq!(fs::read_to_string(&settings).unwrap(), original);
    assert_eq!(fs::read_to_string(&kept).unwrap(), original);

    fs::write(&settings, "{ malformed").unwrap();
    let result = run(&request);
    assert_eq!(result["status"], "partial");
    assert_eq!(result["removed_hook_count"], 0);
    assert_eq!(result["affected_harness_count"], 1);
    assert_eq!(
        result["remaining"],
        json!([
            {"harness": "claude-code", "path": "", "hook_count": 2},
            {"harness": "codex", "path": "", "hook_count": 1},
        ])
    );
    assert_eq!(
        result["backups"],
        json!([request["report"]["full"]["backups"][0]])
    );
    assert_eq!(fs::read_to_string(&kept).unwrap(), original);

    request["report"]["full"]["backups"][0]["backup_path"] = json!(settings);
    assert_eq!(
        run_command(request.to_string().as_bytes()).unwrap_err(),
        invalid()
    );
    assert_eq!(fs::read_to_string(&settings).unwrap(), "{ malformed");
}
