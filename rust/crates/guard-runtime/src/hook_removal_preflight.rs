//! Classify the fresh removal scan before any adapter or backup work starts.

use std::collections::HashSet;

use serde_json::{json, Value};

use super::{invalid, scan_plans, PlanRequest, PlanRow, MAX_HARNESSES};

pub(crate) const FEATURE: &str = "native-hook-removal-preflight-v1";
pub(super) const REINSTALL_COMMAND: &str = "hol-guard install --all";

pub(super) fn answer(request: &PlanRequest, dry_run: bool) -> Result<Value, String> {
    if request.harnesses.len() > MAX_HARNESSES {
        return Err(invalid());
    }
    let (rows, unavailable) =
        scan_plans(request, true).unwrap_or_else(|_| (unknown_scope(request), true));
    if unavailable && !dry_run {
        return Ok(json!({ "report": incomplete_report(&rows) }));
    }
    if dry_run || rows.is_empty() {
        let status = if rows.is_empty() {
            "nothing_to_remove"
        } else {
            "planned"
        };
        let mut report = json!({
            "dry_run": dry_run,
            "status": status,
            "harnesses": rows,
            "removed_hook_count": 0,
            "reinstall_command": REINSTALL_COMMAND,
        });
        if !dry_run {
            report["backup_dir"] = Value::Null;
        }
        return Ok(json!({ "report": report }));
    }
    Ok(json!({ "plans": rows }))
}

fn unknown_scope(request: &PlanRequest) -> Vec<PlanRow<'_>> {
    let active: HashSet<_> = request.active.iter().map(String::as_str).collect();
    request
        .harnesses
        .iter()
        .map(|harness| {
            let mut reasons = Vec::new();
            if active.contains(harness.as_str()) {
                reasons.push("managed_install");
            }
            reasons.push("hook_scan_unavailable");
            PlanRow {
                harness,
                reasons,
                files_with_hooks: Vec::new(),
                hook_count: 0,
            }
        })
        .collect()
}

fn incomplete_report(rows: &[PlanRow<'_>]) -> Value {
    let harnesses: Vec<_> = rows
        .iter()
        .map(|row| {
            json!({
                "harness": row.harness,
                "reasons": row.reasons,
                "adapter_uninstall": "skipped",
                "backup_error": "native hook removal plan unavailable",
            })
        })
        .collect();
    let remaining: Vec<_> = rows
        .iter()
        .map(|row| json!({ "harness": row.harness, "path": "", "hook_count": 0 }))
        .collect();
    json!({
        "dry_run": false,
        "status": "partial",
        "harnesses": harnesses,
        "removed_hook_count": 0,
        "affected_harness_count": 0,
        "backup_dir": null,
        "backups": [],
        "remaining": remaining,
        "reinstall_command": REINSTALL_COMMAND,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hook_removal_sweep::run_command;
    use std::fs;
    use std::path::Path;

    fn preflight(home: &Path, active: &[&str], dry_run: bool) -> Value {
        let request = json!({
            "schema": "hook-removal-sweep.v1",
            "op": "preflight",
            "plan": {
                "home": home,
                "workspace": null,
                "harnesses": ["claude-code", "codex"],
                "active": active,
            },
            "dry_run": dry_run,
        });
        let response = run_command(request.to_string().as_bytes()).unwrap();
        serde_json::from_slice(&response).unwrap()
    }

    #[test]
    fn the_fresh_scan_reports_empty_or_returns_only_complete_targets() {
        let directory = tempfile::tempdir().unwrap();
        let home = directory.path();
        assert_eq!(
            preflight(home, &[], false),
            json!({"report": {
                "dry_run": false,
                "status": "nothing_to_remove",
                "harnesses": [],
                "removed_hook_count": 0,
                "backup_dir": null,
                "reinstall_command": REINSTALL_COMMAND,
            }})
        );

        let settings = home.join(".claude/settings.json");
        fs::create_dir_all(settings.parent().unwrap()).unwrap();
        let original = json!({"hooks": {"PreToolUse": [{"hooks": [{
            "type": "command", "command": "hol-guard hook --harness claude-code --event PreToolUse"
        }]}]}})
        .to_string();
        fs::write(&settings, &original).unwrap();

        let ready = preflight(home, &["codex"], false);
        let rows = ready["plans"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["harness"], "claude-code");
        assert_eq!(rows[0]["hook_count"], 1);
        assert_eq!(rows[1]["harness"], "codex");
        assert_eq!(rows[1]["reasons"], json!(["managed_install"]));
        assert_eq!(
            preflight(home, &["codex"], true),
            json!({"report": {
                "dry_run": true,
                "status": "planned",
                "harnesses": rows,
                "removed_hook_count": 0,
                "reinstall_command": REINSTALL_COMMAND,
            }})
        );
        assert_eq!(fs::read_to_string(settings).unwrap(), original);
    }

    #[test]
    fn an_unavailable_scan_is_partial_and_authorizes_no_adapter_targets() {
        let invalid_home = Path::new("relative");
        let answer = preflight(invalid_home, &["codex"], false);
        let report = &answer["report"];
        assert!(answer.get("plans").is_none());
        assert_eq!(report["status"], "partial");
        assert_eq!(report["backup_dir"], Value::Null);
        assert_eq!(report["backups"], json!([]));
        assert_eq!(report["removed_hook_count"], 0);
        assert_eq!(report["affected_harness_count"], 0);
        assert_eq!(
            report["harnesses"][1],
            json!({
                "harness": "codex",
                "reasons": ["managed_install", "hook_scan_unavailable"],
                "adapter_uninstall": "skipped",
                "backup_error": "native hook removal plan unavailable",
            })
        );
        let dry_run = preflight(invalid_home, &["codex"], true);
        assert_eq!(dry_run["report"]["status"], "planned");
        assert!(dry_run["report"].get("backup_dir").is_none());

        let oversized = json!({
            "schema": "hook-removal-sweep.v1",
            "op": "preflight",
            "plan": {
                "home": invalid_home,
                "workspace": null,
                "harnesses": vec!["codex"; MAX_HARNESSES + 1],
                "active": [],
            },
        });
        assert!(run_command(oversized.to_string().as_bytes()).is_err());
    }

    #[test]
    fn an_invalid_config_blocks_removal_even_when_another_harness_is_active() {
        let directory = tempfile::tempdir().unwrap();
        let home = directory.path();
        let settings = home.join(".claude/settings.json");
        fs::create_dir_all(settings.parent().unwrap()).unwrap();
        fs::write(&settings, "{").unwrap();

        for active in [&[][..], &["codex"][..]] {
            let answer = preflight(home, active, false);
            assert!(answer.get("plans").is_none());
            assert_eq!(answer["report"]["status"], "partial");
            assert_eq!(answer["report"]["harnesses"][0]["harness"], "claude-code");
            assert_eq!(
                answer["report"]["harnesses"][0]["reasons"],
                json!(["hook_scan_unavailable"])
            );
            assert_eq!(
                answer["report"]["harnesses"][0]["adapter_uninstall"],
                "skipped"
            );
            assert_eq!(
                answer["report"]["harnesses"].as_array().unwrap().len(),
                1 + active.len()
            );
        }

        let dry_run = preflight(home, &[], true);
        assert_eq!(dry_run["report"]["status"], "planned");
        assert_eq!(
            dry_run["report"]["harnesses"][0]["reasons"],
            json!(["hook_scan_unavailable"])
        );
        assert_eq!(fs::read_to_string(settings).unwrap(), "{");
    }

    #[cfg(unix)]
    #[test]
    fn an_invalid_symlink_target_is_an_incomplete_scan() {
        let directory = tempfile::tempdir().unwrap();
        let home = directory.path();
        let settings = home.join(".claude/settings.json");
        let target = home.join("target.json");
        fs::create_dir_all(settings.parent().unwrap()).unwrap();
        fs::write(&target, "{").unwrap();
        std::os::unix::fs::symlink(&target, &settings).unwrap();

        let answer = preflight(home, &[], false);
        assert!(answer.get("plans").is_none());
        assert_eq!(answer["report"]["status"], "partial");
        assert_eq!(
            answer["report"]["harnesses"][0]["reasons"],
            json!(["hook_scan_unavailable"])
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "{");
        assert!(fs::symlink_metadata(settings).unwrap().is_symlink());
    }
}
