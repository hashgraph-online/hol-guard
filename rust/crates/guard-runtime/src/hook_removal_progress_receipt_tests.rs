use std::fs;

use super::*;
use crate::harness_adapter::dispatch;
use crate::hook_removal_sweep::tests::claude_settings;
use crate::hook_removal_sweep::{run_command, SCHEMA as WIRE_SCHEMA};

#[test]
fn occupied_backup_root_skips_and_acknowledged_finish_retires_only_receipt_data() {
    check_retirement(false);
    check_retirement(true);
}

fn check_retirement(compact: bool) {
    let temp = tempfile::tempdir().unwrap();
    let guard = temp.path().join("guard");
    let home = temp.path().join("home");
    let config = home.join(".claude/settings.json");
    fs::create_dir(&guard).unwrap();
    #[cfg(windows)]
    crate::resident_state::protect_windows_private_path(&guard, true, &guard).unwrap();
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    let original = claude_settings().to_string();
    fs::write(&config, &original).unwrap();
    let backup_root = guard.join("backups");
    fs::write(&backup_root, b"occupied").unwrap();

    let id = "0123456789abcdef0123456789abcdef";
    let step = json!({
        "op": "hook_removal_workflow",
        "harness": "claude-code",
        "context": { "home": home, "guard_home": guard, "user_home": home, "probes": false },
        "workflow_receipt_id": id,
        "workflow": {
            "stamp": "20261211T000000Z", "now": "2026-12-11T00:00:00+00:00", "source": "default",
            "targets": [{ "harness": "claude-code", "hook_count": 2, "reasons": [] }],
        },
    });
    let answer = dispatch(&step).unwrap();
    assert_eq!(answer["next_harness"], Value::Null);
    assert_eq!(
        answer["workflow"]["results"][0]["adapter_uninstall"],
        "skipped"
    );
    assert!(answer["workflow"]["results"][0]["backup_error"]
        .as_str()
        .unwrap()
        .starts_with("backup_failed: "));
    assert_eq!(answer["workflow"]["entries"], json!([]));
    assert_eq!(fs::read_to_string(config).unwrap(), original);
    assert_eq!(fs::read(backup_root).unwrap(), b"occupied");

    let recover = json!({
        "schema": WIRE_SCHEMA, "op": "finish-report",
        "finish_report": {
            "receipt_workflow": step["workflow"], "receipt_id": id, "guard_home": guard, "home": home,
        },
    });
    assert!(run_command(recover.to_string().as_bytes()).is_ok());
    let mut completed: RecoverWorkflow =
        serde_json::from_value(recover["finish_report"].clone()).unwrap();
    assert!(completion_binding(&completed).is_err());
    completed.receipt_workflow = Progress::decode(answer["workflow"].clone()).unwrap();
    let mut confirmed = json!({
        "schema": WIRE_SCHEMA, "op": "finish-report",
        "finish_report": {
            "initial": recover["finish_report"], "acknowledgement": "0".repeat(64),
        },
    });
    assert!(run_command(confirmed.to_string().as_bytes()).is_err());
    assert!(run_command(recover.to_string().as_bytes()).is_ok());
    confirmed["finish_report"]["acknowledgement"] = json!(completion_binding(&completed).unwrap());
    let mut wrong_home = confirmed.clone();
    wrong_home["finish_report"]["initial"]["home"] = json!(home.join("other"));
    assert!(run_command(wrong_home.to_string().as_bytes()).is_err());
    if compact {
        assert!(run_command(confirmed.to_string().as_bytes()).is_ok());
    } else {
        let retired = json!({
            "schema": WIRE_SCHEMA, "op": "finish-report",
            "finish_report": {
                "retired_workflow": answer["workflow"], "receipt_id": id, "guard_home": guard, "home": home,
            },
        });
        assert!(run_command(retired.to_string().as_bytes()).is_ok());
    }
    assert!(run_command(confirmed.to_string().as_bytes()).is_err());
    let paths = fs::read_dir(guard.join("hook-removal-receipts"))
        .unwrap()
        .map(|file| {
            file.unwrap()
                .path()
                .extension()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(paths, ["attempt".to_owned(), "retired".to_owned()].into());
    assert!(run_command(recover.to_string().as_bytes()).is_err());
    assert_eq!(dispatch(&step), Err(UNAVAILABLE));
}

#[cfg(unix)]
#[test]
fn reads_an_applied_step_once_and_leaves_a_stopped_attempt_unknown() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let guard = temp.path().join("guard");
    let home = temp.path().join("home");
    let config = home.join(".claude/settings.json");
    fs::create_dir(&guard).unwrap();
    let backup_volume = temp.path().join("backup-volume");
    fs::create_dir(&backup_volume).unwrap();
    symlink(&backup_volume, guard.join("backups")).unwrap();
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(&config, "{}").unwrap();
    let id = "0123456789abcdef0123456789abcdef";
    let targets = ["claude-code", "codex", "cursor"]
        .map(|harness| json!({"harness": harness, "hook_count": 1, "reasons": []}));
    let mut step = json!({
        "op": "hook_removal_workflow",
        "harness": "claude-code",
        "context": { "home": home, "guard_home": guard, "user_home": home, "probes": false },
        "workflow_receipt_id": id,
        "adapter_error": "fixture adapter outcome",
        "workflow": {
            "stamp": "20261211T000000Z", "now": "2026-12-11T00:00:00+00:00", "source": "default",
            "targets": targets,
        },
    });
    let first = dispatch(&step).unwrap();
    step["harness"] = json!("codex");
    step["workflow"] = first["workflow"].clone();
    let state = Progress::decode(step["workflow"].clone()).unwrap();
    let mut read = json!({
        "schema": WIRE_SCHEMA, "op": "finish-report",
        "finish_report": { "receipt_workflow": state, "receipt_id": id, "guard_home": guard, "home": home },
    });
    let recover = |request: &Value| {
        run_command(request.to_string().as_bytes())
            .map(|bytes| serde_json::from_slice::<Value>(&bytes).unwrap())
    };
    let interrupted_report = |read: &Value| {
        recover(
            &json!({"schema": WIRE_SCHEMA, "op": "finish-report", "finish_report": {
                "interrupted_workflow": read["finish_report"], "transport_error": "reply lost"
            }}),
        )
        .unwrap()
    };
    assert!(recover(&read).is_err());
    let stopped_id = "1123456789abcdef0123456789abcdef";
    let stopped = claim(stopped_id, &state, &guard, &home, None).unwrap();
    let unpublished = serde_json::to_vec(&Record {
        binding: stopped.receipt.binding.clone(),
        answer: json!({"result":{"adapter_uninstall":"ok"},"backups":[]}),
    })
    .unwrap();
    write_file(
        &stopped.receipt,
        &stopped.directory,
        &stopped.receipt.step_name(stopped.receipt.step, "data"),
        &unpublished,
    )
    .unwrap();
    read["finish_report"]["receipt_id"] = json!(stopped_id);
    assert!(recover(&read).is_err());
    assert_eq!(
        interrupted_report(&read)["harnesses"][1]["adapter_error"],
        "reply lost"
    );
    drop(stopped);
    assert!(claim(stopped_id, &state, &guard, &home, None).is_err());
    let _lost = dispatch(&step).unwrap();
    assert_eq!(dispatch(&step), Err(UNAVAILABLE));
    read["finish_report"]["receipt_id"] = json!(id);
    let report = recover(&read).unwrap();
    assert_eq!(interrupted_report(&read), report);
    assert_eq!(report["status"], "partial");
    assert_eq!(
        report["harnesses"][1]["adapter_error"],
        "fixture adapter outcome"
    );
    assert_eq!(report["harnesses"][2]["adapter_uninstall"], "skipped");
    assert_eq!(report["backups"][0]["original_path"], json!(config));
    let saved = Path::new(report["backups"][0]["backup_path"].as_str().unwrap());
    assert_eq!(fs::read_to_string(saved).unwrap(), "{}");
    assert!(!saved.parent().unwrap().join("manifest.json").exists());
    read["finish_report"]["home"] = json!(home.join("different"));
    assert!(recover(&read).is_err());
}
