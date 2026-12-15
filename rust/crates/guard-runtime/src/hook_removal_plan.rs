//! Read-only plans and post-removal verification for the ordered harness roster.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use super::{
    absolute, backup, event_names, invalid, load, prune_guard_hooks, split_candidates,
    sweep_config_file, Candidates, HarnessScope, SweepResult, MAX_CANDIDATES,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

const MAX_HARNESSES: usize = 64;

#[path = "hook_removal_finish_report.rs"]
mod finish_report;
pub(super) use finish_report::{finish, FinishReport};
#[path = "hook_removal_preflight.rs"]
pub(crate) mod preflight;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlanRequest {
    home: String,
    workspace: Option<String>,
    pub(crate) harnesses: Vec<String>,
    active: Vec<String>,
}

#[derive(Serialize)]
struct PlanRow<'a> {
    harness: &'a str,
    reasons: Vec<&'static str>,
    files_with_hooks: Vec<String>,
    hook_count: usize,
}

pub(super) fn answer(request: &PlanRequest, preflight: Option<bool>) -> Result<Value, String> {
    Ok(match preflight {
        Some(dry_run) => preflight::answer(request, dry_run)?,
        None => {
            let (rows, incomplete) = scan_plans(request)?;
            let clean = !request.harnesses.is_empty() && !incomplete && rows.is_empty();
            json!({ "plans": rows, "clean": clean })
        }
    })
}

impl PlanRequest {
    pub(crate) fn affected_harnesses(&self) -> Result<String, String> {
        let (rows, _) = scan_plans(self)?;
        Ok(rows
            .iter()
            .map(|row| row.harness)
            .collect::<Vec<_>>()
            .join(", "))
    }
}

fn scan_plans(request: &PlanRequest) -> Result<(Vec<PlanRow<'_>>, bool), String> {
    validate_roots(
        &request.home,
        request.workspace.as_deref(),
        request.harnesses.len(),
    )?;
    let active: HashSet<&str> = request.active.iter().map(String::as_str).collect();
    let mut seen = HashSet::new();
    let mut plans = Vec::new();
    let mut incomplete = false;
    for harness in &request.harnesses {
        if harness.is_empty() || !seen.insert(harness.as_str()) {
            return Err(invalid());
        }
        let (files, links, mut failed) =
            discover(harness, &request.home, request.workspace.as_deref())?;
        let mut reasons = Vec::new();
        if active.contains(harness.as_str()) {
            reasons.push("managed_install");
        }
        let mut files_with_hooks = Vec::new();
        let mut hook_count = 0;
        for scan in scan_results(&files, &links) {
            match scan {
                Ok(Some(result)) => {
                    failed |= result
                        .error
                        .is_some_and(|error| error != "symlink_not_followed");
                    if result.removed > 0 {
                        files_with_hooks.push(result.path.to_owned());
                        hook_count += result.removed;
                    }
                }
                Err(_) => failed = true,
                Ok(None) => {}
            }
        }
        if hook_count > 0 {
            reasons.push("hooks_in_config");
        }
        if failed {
            reasons.push("hook_scan_unavailable");
        }
        incomplete |= failed;
        if !reasons.is_empty() {
            plans.push(PlanRow {
                harness,
                reasons,
                files_with_hooks,
                hook_count,
            });
        }
    }
    Ok((plans, incomplete))
}

fn validate_roots(home: &str, workspace: Option<&str>, count: usize) -> Result<(), String> {
    absolute(home)?;
    workspace.map(absolute).transpose()?;
    if count > MAX_HARNESSES {
        return Err(invalid());
    }
    Ok(())
}

fn discover(
    harness: &str,
    home: &str,
    workspace: Option<&str>,
) -> Result<(Candidates, Candidates, bool), String> {
    let scope = HarnessScope {
        harness: harness.to_owned(),
        home: home.to_owned(),
        workspace: workspace.map(str::to_owned),
    };
    let (candidates, roots) = scope.candidates()?;
    if candidates.len() > MAX_CANDIDATES {
        return Err(invalid());
    }
    Ok(split_candidates(candidates, &roots))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReportRequest {
    home: String,
    workspace: Option<String>,
    outcomes: Vec<HarnessOutcome>,
    full: Option<FullReport>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HarnessOutcome {
    harness: String,
    hook_count: u64,
    adapter_uninstall: UninstallStatus,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum UninstallStatus {
    Ok,
    Error,
    Skipped,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FullReport {
    harnesses: Vec<Map<String, Value>>,
    backup_dir: Option<PathBuf>,
    backups: Vec<ReportedBackup>,
    retain_existing: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReportedBackup {
    harness: String,
    original_path: PathBuf,
    backup_path: PathBuf,
}

fn validate_report(request: &ReportRequest) -> Result<u64, String> {
    validate_roots(
        &request.home,
        request.workspace.as_deref(),
        request.outcomes.len(),
    )?;
    let mut seen = HashSet::new();
    request.outcomes.iter().try_fold(0_u64, |count, outcome| {
        if outcome.harness.is_empty() || !seen.insert(outcome.harness.as_str()) {
            return Err(invalid());
        }
        count.checked_add(outcome.hook_count).ok_or_else(invalid)
    })
}

pub(super) fn report(request: &ReportRequest) -> Result<Value, String> {
    let initial_count = validate_report(request)?;
    let Some(full) = &request.full else {
        return verify(request, initial_count);
    };
    validate_full_report(request, full)?;
    Ok(render_full_report(request, full, initial_count))
}

fn validate_full_report(request: &ReportRequest, full: &FullReport) -> Result<(), String> {
    let directory = full.backup_dir.as_deref();
    if full.harnesses.len() != request.outcomes.len()
        || full.backups.len() > super::backup::MAX_FINALIZE_ENTRIES
        || directory.is_some_and(|path| !path.is_absolute())
        || full
            .harnesses
            .iter()
            .zip(&request.outcomes)
            .any(|(row, outcome)| {
                row.get("harness").and_then(Value::as_str) != Some(outcome.harness.as_str())
                    || row.get("adapter_uninstall") != Some(&json!(outcome.adapter_uninstall))
            })
        || full.backups.iter().any(|backup| {
            !backup.original_path.is_absolute()
                || !backup.backup_path.is_absolute()
                || backup.backup_path.parent() != directory
        })
    {
        return Err(invalid());
    }
    Ok(())
}

fn render_full_report(request: &ReportRequest, full: &FullReport, initial_count: u64) -> Value {
    let mut report = verify(request, initial_count).unwrap_or_else(|_| unverified_report(request));
    if full.retain_existing {
        report["status"] = json!("partial");
    }
    let copies: Vec<_> = full
        .backups
        .iter()
        .filter(|backup| !full.retain_existing || backup.backup_path.symlink_metadata().is_ok())
        .collect();
    report["dry_run"] = json!(false);
    report["reinstall_command"] = json!(super::REINSTALL_COMMAND);
    report["harnesses"] = json!(full.harnesses);
    report["backup_dir"] = json!(full.backup_dir);
    report["backups"] = json!(copies);
    report
}

fn unverified_report(request: &ReportRequest) -> Value {
    let remaining: Vec<_> = request
        .outcomes
        .iter()
        .map(|outcome| json!({"harness": outcome.harness, "path": "", "hook_count": outcome.hook_count}))
        .collect();
    let affected = request
        .outcomes
        .iter()
        .filter(|outcome| matches!(outcome.adapter_uninstall, UninstallStatus::Ok))
        .count();
    json!({
        "status": "partial",
        "remaining": remaining,
        "removed_hook_count": 0,
        "affected_harness_count": affected,
    })
}

fn verify(request: &ReportRequest, initial_count: u64) -> Result<Value, String> {
    let mut remaining = Vec::new();
    let mut remaining_count = 0_u64;
    let mut affected_count = 0;
    for outcome in &request.outcomes {
        let harness = &outcome.harness;
        affected_count += usize::from(matches!(outcome.adapter_uninstall, UninstallStatus::Ok));
        let (files, links, incomplete) =
            discover(harness, &request.home, request.workspace.as_deref())?;
        if incomplete {
            return Err(unverified_scan());
        }
        for scan in scan_results(&files, &links) {
            let Some(item) = scan.map_err(|_| unverified_scan())? else {
                continue;
            };
            if item
                .error
                .is_some_and(|error| error != "symlink_not_followed")
            {
                return Err(unverified_scan());
            }
            if item.removed == 0 {
                continue;
            }
            remaining_count += item.removed as u64;
            let path: PathBuf = Path::new(item.path).components().collect();
            remaining.push(json!({
                "harness": harness, "path": path, "hook_count": item.removed,
            }));
        }
    }
    let status = if remaining.is_empty() && affected_count == request.outcomes.len() {
        "removed"
    } else {
        "partial"
    };
    Ok(json!({
        "status": status,
        "remaining": remaining,
        "removed_hook_count": initial_count.saturating_sub(remaining_count),
        "affected_harness_count": affected_count,
    }))
}

fn unverified_scan() -> String {
    "hook_removal_report_scan_unavailable".to_owned()
}

fn scan_results<'a>(
    files: &'a Candidates,
    links: &'a Candidates,
) -> impl Iterator<Item = Result<Option<SweepResult<'a>>, &'static str>> {
    files
        .iter()
        .map(|(text, path)| Ok(Some(sweep_config_file(text, path, true))))
        .chain(
            links
                .iter()
                .map(|(text, path)| inspect_symlinked(text, path, true)),
        )
}

pub(super) fn inspect_symlinked<'a>(
    text: &'a str,
    path: &Path,
    dry_run: bool,
) -> Result<Option<SweepResult<'a>>, &'static str> {
    let target = match fs::canonicalize(path) {
        Ok(target) => target,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("read_failed"),
    };
    let config = match load(&target) {
        Ok(config) => config,
        Err("not_regular_file") => return Ok(None),
        Err(error) => return Err(error),
    };
    Ok(
        prune_guard_hooks(&config.payload()).map(|(_, removed)| SweepResult {
            path: text,
            removed: if dry_run { removed.len() } else { 0 },
            wrote: false,
            error: Some("symlink_not_followed"),
            events: event_names(&removed),
        }),
    )
}

#[cfg(test)]
mod tests {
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
        let result: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(result["clean"], false);
        assert_eq!(
            result["plans"],
            json!([
                {"harness": "grok", "reasons": ["managed_install"], "files_with_hooks": [], "hook_count": 0},
                {"harness": "claude-code", "reasons": ["managed_install", "hooks_in_config"],
                    "files_with_hooks": [settings], "hook_count": 1},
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
}
