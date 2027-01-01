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
    pub(super) home: String,
    pub(super) workspace: Option<String>,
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

pub(super) fn answer(request: &PlanRequest, sweep: &super::Request) -> Result<Value, String> {
    if sweep.op == "preflight" {
        return preflight::answer(request, sweep.dry_run, sweep.start.as_ref());
    }
    if sweep.op == "post-state" {
        return preflight::post_state(request);
    }
    let (rows, incomplete) = scan_plans(request)?;
    let clean = scan_clean(!request.harnesses.is_empty(), !rows.is_empty(), incomplete);
    Ok(json!({ "plans": rows, "clean": clean }))
}

fn scan_clean(has_scope: bool, has_rows: bool, incomplete: bool) -> bool {
    has_scope && !has_rows && !incomplete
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
    let (files, links, incomplete) = split_candidates(candidates, &roots);
    let unknown = crate::harness_contract_registry::config_paths(harness).is_none();
    Ok((files, links, incomplete || unknown))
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
#[path = "hook_removal_plan_tests.rs"]
mod tests;
