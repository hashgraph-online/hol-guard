//! Finalize hook-removal backups and report their verified result in one operation.

use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{Map, Value};

use super::super::progress;
use super::{
    backup, invalid, render_full_report, validate_full_report, validate_report, FullReport,
    ReportRequest, ReportedBackup,
};

impl From<&backup::BackupEntry> for ReportedBackup {
    fn from(entry: &backup::BackupEntry) -> Self {
        Self {
            harness: entry.harness.clone(),
            original_path: PathBuf::from(&entry.original_path),
            backup_path: PathBuf::from(&entry.backup_path),
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(in super::super) enum FinishReport {
    Prepared(PreparedReport),
    Workflow(progress::FinishWorkflow),
    Abandoned(progress::AbandonedWorkflow),
    Recovered(progress::receipt::RecoverWorkflow),
    Interrupted(progress::receipt::InterruptedWorkflow),
    Retired(progress::receipt::RetireWorkflow),
    Confirmed(progress::receipt::ConfirmedWorkflow),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct PreparedReport {
    report: ReportRequest,
    harnesses: Vec<Map<String, Value>>,
    backup_dir: PathBuf,
    entries: Vec<backup::BackupEntry>,
    stamp: String,
    retain_existing: bool,
}

pub(in super::super) fn finish(request: &FinishReport) -> Result<Value, String> {
    match request {
        FinishReport::Prepared(report) => finish_prepared(report),
        FinishReport::Workflow(workflow) => progress::finish(workflow),
        FinishReport::Abandoned(workflow) => progress::abandoned(workflow),
        FinishReport::Recovered(workflow) => progress::receipt::recover(workflow),
        FinishReport::Interrupted(workflow) => progress::receipt::interrupted(workflow),
        FinishReport::Retired(workflow) => progress::receipt::retire(workflow),
        FinishReport::Confirmed(workflow) => progress::receipt::confirm(workflow),
    }
}

fn finish_prepared(request: &PreparedReport) -> Result<Value, String> {
    if request.report.full.is_some() {
        return Err(invalid());
    }
    let initial_count = validate_report(&request.report)?;
    let mut full = FullReport {
        harnesses: request.harnesses.clone(),
        backup_dir: Some(request.backup_dir.clone()),
        backups: request.entries.iter().map(ReportedBackup::from).collect(),
        retain_existing: request.retain_existing,
    };
    validate_full_report(&request.report, &full)?;
    if !request.retain_existing {
        let kept = backup::finalize_entries(&request.backup_dir, &request.stamp, &request.entries)?;
        full.backup_dir = (!kept.is_empty()).then(|| request.backup_dir.clone());
        full.backups = kept.iter().map(ReportedBackup::from).collect();
    }
    Ok(render_full_report(&request.report, &full, initial_count))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use serde_json::json;

    use super::super::super::{run_command, SCHEMA};
    use super::backup::copy_candidates;
    use super::Value;

    fn run(request: &Value) -> Result<Value, String> {
        let bytes = run_command(request.to_string().as_bytes())?;
        Ok(serde_json::from_slice(&bytes).expect("finish returns JSON"))
    }

    #[test]
    fn validates_before_pruning_and_keeps_only_the_changed_file() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("backups");
        let changed = root.path().join("changed.json");
        let unchanged = root.path().join("unchanged.json");
        for path in [&changed, &unchanged] {
            fs::write(path, "{}").unwrap();
        }
        let paths = [&changed, &unchanged].map(|path| path.to_str().unwrap().to_owned());
        let copies = copy_candidates(&directory, "claude-code", &paths, &[], true).unwrap();
        let changed_copy = Path::new(copies["entries"][0]["backup_path"].as_str().unwrap());
        let unchanged_copy = Path::new(copies["entries"][1]["backup_path"].as_str().unwrap());
        fs::write(&changed, "{\"changed\":true}").unwrap();
        let mut request = json!({
            "schema": SCHEMA,
            "op": "finish-report",
            "finish_report": {
                "report": {"home": root.path(), "outcomes": [
                    {"harness": "claude-code", "adapter_uninstall": "ok", "hook_count": 1}
                ]},
                "harnesses": [{"harness": "codex", "adapter_uninstall": "ok"}],
                "backup_dir": directory,
                "entries": copies["entries"],
                "stamp": "20261211T000000Z",
                "retain_existing": false,
            },
        });

        assert!(run(&request).is_err());
        assert!(unchanged_copy.is_file());

        request["finish_report"]["harnesses"][0]["harness"] = json!("claude-code");
        request["finish_report"]["retain_existing"] = json!(true);
        let uncertain = run(&request).unwrap();
        assert_eq!(uncertain["status"], "partial");
        assert_eq!(uncertain["backups"].as_array().unwrap().len(), 2);
        assert!(unchanged_copy.is_file());

        request["finish_report"]["retain_existing"] = json!(false);
        let confirmed = run(&request).unwrap();
        assert_eq!(confirmed["removed_hook_count"], 1);
        assert_eq!(confirmed["backups"].as_array().unwrap().len(), 1);
        assert_eq!(confirmed["backups"][0]["backup_path"], json!(changed_copy));
        assert_eq!(fs::read_to_string(changed_copy).unwrap(), "{}");
        assert!(!unchanged_copy.exists());
        assert!(directory.join("manifest.json").is_file());
    }
}
