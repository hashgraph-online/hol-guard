//! Classify the fresh removal scan before any adapter or backup work starts.

use std::collections::HashSet;

use serde_json::{json, Value};

use super::super::REINSTALL_COMMAND;
use super::{invalid, scan_plans, PlanRequest, PlanRow, MAX_HARNESSES};

pub(crate) const FEATURE: &str = "native-hook-removal-preflight-v1";

const RECEIPT_BYTES: usize = 16;
pub(crate) const START_FEATURE: &str = "native-hook-removal-start-v1";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Start {
    now: String,
    source: String,
}

impl Start {
    /// Build the initial ledger directly from the authorized fresh scan. Do not
    /// carry configuration paths, adapter facts or results into this request.
    fn prepare(&self, rows: &[PlanRow<'_>]) -> Result<Value, String> {
        let time = chrono::DateTime::parse_from_rfc3339(&self.now)
            .map(|date| date.naive_local())
            .or_else(|_| self.now.parse::<chrono::NaiveDateTime>())
            .map_err(|_| invalid())?;
        let targets: Vec<_> = rows
            .iter()
            .map(|row| {
                json!({
                    "harness": row.harness,
                    "reasons": row.reasons,
                    "hook_count": row.hook_count,
                })
            })
            .collect();
        let mut id = [0; RECEIPT_BYTES];
        getrandom::fill(&mut id).map_err(|_| invalid())?;
        Ok(json!({
            "receipt_id": hex::encode(id),
            "workflow": {
                "targets": targets,
                "stamp": time.format("%Y%m%dT%H%M%SZ").to_string(),
                "now": self.now,
                "source": self.source,
            },
        }))
    }
}

fn scan(request: &PlanRequest) -> Result<(Vec<PlanRow<'_>>, bool), String> {
    if request.harnesses.len() > MAX_HARNESSES {
        return Err(invalid());
    }
    Ok(scan_plans(request).unwrap_or_else(|_| (unknown_scope(request), true)))
}

/// A preview from an earlier launcher can omit failed scans. Only certify
/// the result of a fresh, complete scan of a nonempty roster.
pub(super) fn post_state(request: &PlanRequest) -> Result<Value, String> {
    let (rows, unavailable) = scan(request)?;
    Ok(json!({
        "clean": super::scan_clean(!request.harnesses.is_empty(), !rows.is_empty(), unavailable),
        "remaining_harnesses": rows,
    }))
}

pub(crate) fn answer(
    request: &PlanRequest,
    dry_run: bool,
    start: Option<&Start>,
) -> Result<Value, String> {
    // No roster is not a completed scan. Reporting nothing_to_remove
    // here would also authorize shutdown after a missing inventory.
    if request.harnesses.is_empty() {
        return Err(invalid());
    }
    let (rows, unavailable) = scan(request)?;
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
    match start {
        Some(start) => start.prepare(&rows),
        None => Ok(json!({ "plans": rows })),
    }
}

fn unknown_scope(request: &PlanRequest) -> Vec<PlanRow<'_>> {
    let active: HashSet<_> = request.active.iter().map(String::as_str).collect();
    request
        .harnesses
        .iter()
        .map(|harness| {
            let reasons = unknown_reasons(active.contains(harness.as_str()));
            PlanRow {
                harness,
                reasons,
                files_with_hooks: Vec::new(),
                hook_count: 0,
            }
        })
        .collect()
}

fn unknown_reasons(managed: bool) -> Vec<&'static str> {
    if managed {
        vec!["managed_install", "hook_scan_unavailable"]
    } else {
        vec!["hook_scan_unavailable"]
    }
}

fn partial_report() -> Value {
    json!({
        "dry_run": false,
        "status": "partial",
        "removed_hook_count": 0,
        "affected_harness_count": 0,
        "backup_dir": null,
        "backups": [],
        "reinstall_command": REINSTALL_COMMAND,
    })
}

fn incomplete_report(rows: &[PlanRow<'_>]) -> Value {
    let mut report = partial_report();
    report["harnesses"] = Value::Array(
        rows.iter()
            .map(|row| {
                json!({
                    "harness": row.harness,
                    "reasons": row.reasons,
                    "adapter_uninstall": "skipped",
                    "backup_error": SCAN_ERROR,
                })
            })
            .collect(),
    );
    report["remaining"] = Value::Array(
        rows.iter()
            .map(|row| json!({ "harness": row.harness, "path": "", "hook_count": 0 }))
            .collect(),
    );
    report
}

const SCAN_ERROR: &str = "native hook removal plan unavailable";

/// Recovery only observes a prefix of the original write. No prefix, even
/// one containing all targets, authorizes retirement of the receipts.
fn controller_delivery(recovery: bool, uncertain: bool) -> Value {
    match (recovery, uncertain) {
        (_, true) => json!({"partial": "display"}),
        (true, false) => json!({}),
        (false, false) => json!({"removed": "acknowledge", "partial": "acknowledge"}),
    }
}

/// Project fixed failure responses for a launcher that cannot start the
/// controller or recover its receipts. Never infer zero changes after dispatch.
pub(crate) fn offline_reports() -> Value {
    let mut unconfirmed = partial_report();
    unconfirmed["outcome_unconfirmed"] = json!(true);
    for key in [
        "possible_backup_dir",
        "removed_hook_count",
        "affected_harness_count",
        "remaining",
    ] {
        unconfirmed[key] = Value::Null;
    }
    let refused = |suffix: &str, detail: &str| {
        json!({
            "report": {"reason": format!("native_hook_removal_{suffix}")},
            "row": {"adapter_uninstall": "skipped", "backup_error": detail},
        })
    };
    // A failed scan always contributes an unknown row. A legacy preview
    // may omit the clean bit entirely, but a post-state reply must carry it.
    let targets = json!({"harness": "nonempty", "reasons": "strings", "hook_count": "u64"});
    let mut plan = targets.clone();
    plan["files_with_hooks"] = json!("strings");
    json!({
        "schema": "hook-removal-offline.v1",
        "scan": {
            "plan": plan,
            "clean": ([false, true].map(|scope| {
                [false, true].map(|rows| super::scan_clean(scope, rows, false))
            })),
        },
        "cli": super::super::control::cli_contract(),
        "transport": super::super::controller::transport(),
        "start": {
            "receipt": format!("[0-9a-f]{{{}}}", RECEIPT_BYTES * 2),
            "fields": {"receipt_id": "string", "workflow": {
                "targets": "array", "now": "string", "source": "string", "stamp": "string"
            }},
            "target": targets,
            "reject": unknown_reasons(false),
            "max_targets": MAX_HARNESSES
        },
        "presence": crate::hook_removal_presence::terminal_contract(),
        "preflight": [["nothing_to_remove", "partial"], ["nothing_to_remove", "planned"]],
        "controller": ([false, true].map(|recovery| {
            [false, true].map(|uncertain| controller_delivery(recovery, uncertain))
        })),
        "unknown_reasons": [unknown_reasons(false), unknown_reasons(true)],
        "preview": {
            "dry_run": true, "status": "planned", "removed_hook_count": 0,
            "reinstall_command": REINSTALL_COMMAND,
        },
        "partial": partial_report(),
        "failures": {
            "scan": {"report": {}, "row": {"adapter_uninstall": "skipped", "backup_error": SCAN_ERROR}},
            "controller": refused("controller_unavailable", "native hook removal controller unavailable; update Guard and retry"),
            "prepare": refused("preparation_failed", "native hook removal request could not be prepared"),
            "size": refused("request_too_large", "native hook removal request exceeds the size limit"),
            "launch": refused("not_dispatched", "native hook removal controller refused the request before launch"),
            "unconfirmed": {
                "report": unconfirmed,
                "row": {"adapter_uninstall": "error", "backup_error": "native hook removal result could not be confirmed"},
            },
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hook_removal_sweep::run_command;
    use std::fs;
    use std::path::Path;

    #[test]
    fn offline_reports_preserve_uncertainty_only_after_dispatch() {
        let input = br#"{"schema":"hook-removal-sweep.v1","op":"offline-reports"}"#;
        let projection: Value =
            serde_json::from_slice(&run_command(input.as_slice()).unwrap()).unwrap();
        let bundled: Value = serde_json::from_str(include_str!(
            "../../../../src/codex_plugin_scanner/guard/contracts/hook-removal-offline.v1.json"
        ))
        .unwrap();
        assert_eq!(projection, bundled);
        let lost = &projection["failures"]["unconfirmed"]["report"];
        assert_eq!(lost["outcome_unconfirmed"], true);
        for key in ["removed_hook_count", "affected_harness_count", "remaining"] {
            assert_eq!(lost.get(key), Some(&Value::Null));
        }
        assert_eq!(projection["partial"]["removed_hook_count"], 0);
        assert!(run_command(
            br#"{"schema":"hook-removal-sweep.v1","op":"offline-reports","path":"file"}"#
                .as_slice()
        )
        .is_err());
    }

    #[test]
    fn only_a_complete_write_scan_can_start_a_fresh_controller() {
        let root = tempfile::tempdir().unwrap();
        let mut request = json!({
            "schema": "hook-removal-sweep.v1", "op": "preflight",
            "plan": {"home":root.path(),"harnesses":["codex"],"active":["codex"]},
            "start": {"now":"2026-12-11T15:04:01.123456-05:00","source":"default"},
        });
        let run = |value: &Value| -> Value {
            serde_json::from_slice(&run_command(value.to_string().as_bytes()).unwrap()).unwrap()
        };
        let first = run(&request);
        assert_eq!(
            first["workflow"],
            json!({
                "now": request["start"]["now"], "source":"default","stamp":"20261211T150401Z",
                "targets":[{"harness":"codex","reasons":["managed_install"],"hook_count":0}],
            })
        );
        assert_eq!(first["receipt_id"].as_str().unwrap().len(), 32);
        assert_ne!(first["receipt_id"], run(&request)["receipt_id"]);
        request["dry_run"] = json!(true);
        assert!(run_command(request.to_string().as_bytes()).is_err());
        request["dry_run"] = json!(false);
        request["op"] = json!("plan");
        assert!(run_command(request.to_string().as_bytes()).is_err());
        request["op"] = json!("preflight");
        request["plan"]["active"] = json!([]);
        assert_eq!(run(&request)["report"]["status"], "nothing_to_remove");
        request["plan"]["home"] = json!("relative");
        let failed = run(&request);
        assert_eq!(failed["report"]["status"], "partial");
        assert!(failed.get("workflow").is_none());
    }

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
