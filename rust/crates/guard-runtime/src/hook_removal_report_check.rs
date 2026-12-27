//! Read-only verification of a standalone finalizer reply. Never repeat backup finalization.
use super::{backup_directory, invalid, plan, Progress, REINSTALL_COMMAND};
use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) const FEATURE: &str = "native-hook-removal-report-check-v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Check {
    workflow: Progress,
    guard_home: String,
    report: Value,
    transport_error: Option<String>,
    advancement_error: Option<String>,
}

pub(crate) const VERIFIED_FINISH_FEATURE: &str = "native-hook-removal-verified-finish-v1";

pub(super) fn verified_reply(work: &super::FinishWorkflow, report: Value) -> Result<Value, String> {
    let check = Check {
        workflow: work.workflow.clone(),
        guard_home: work.guard_home.clone(),
        report,
        transport_error: work.transport_error.clone(),
        advancement_error: work.advancement_error.clone(),
    };
    check.verify()?;
    Ok(json!({"verified_report": check.report}))
}

impl Check {
    pub(crate) fn verify(&self) -> Result<Value, String> {
        let mut progress = self.workflow.clone();
        progress.validate()?;
        let directory = backup_directory(&self.guard_home, &progress.stamp)?;
        let report = &self.report;
        let remaining = report["remaining"].as_array().ok_or_else(invalid)?;
        let copies = report["backups"].as_array().ok_or_else(invalid)?;
        let interrupted = self.transport_error.is_some() || self.advancement_error.is_some();
        if interrupted {
            if self.transport_error.is_some() && self.advancement_error.is_some() {
                return Err(invalid());
            }
            if self.advancement_error.is_some() {
                progress.record_pending(None, false);
            } else {
                progress.record_pending(self.transport_error.as_deref(), true);
            }
        }
        let affected = progress
            .results
            .iter()
            .filter(|row| row.get("adapter_uninstall").and_then(Value::as_str) == Some("ok"))
            .count();
        let initial: u64 = progress.targets.iter().map(|t| t.hook_count).sum();
        let valid_status = match report["status"].as_str() {
            Some("removed") => {
                !interrupted
                    && remaining.is_empty()
                    && affected == progress.targets.len()
                    && report["removed_hook_count"] == initial
            }
            Some("partial") => true,
            _ => false,
        };
        if !valid_status
            || progress.next_harness().is_some()
            || report["dry_run"] != false
            || report["reinstall_command"] != REINSTALL_COMMAND
            || report["harnesses"] != json!(progress.results)
            || report["workflow_error"] != json!(self.advancement_error)
            || report["affected_harness_count"] != affected
            || report["removed_hook_count"]
                .as_u64()
                .is_none_or(|n| n > initial)
            || (report["backup_dir"] != json!(directory)
                && (!copies.is_empty() || report.get("backup_dir") != Some(&Value::Null)))
        {
            return Err(invalid());
        }
        let known: Vec<_> = progress
            .entries
            .iter()
            .map(|entry| json!(plan::ReportedBackup::from(entry)))
            .collect();
        if copies.len() > known.len()
            || copies
                .iter()
                .enumerate()
                .any(|(i, copy)| !known.contains(copy) || copies[..i].contains(copy))
        {
            return Err(invalid());
        }
        Ok(json!({"verified": true}))
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::{run_command, SCHEMA};
    use super::*;

    #[test]
    fn binds_the_final_reply_to_the_acknowledged_work_without_touching_backups() {
        let temp = tempfile::tempdir().unwrap();
        let stamp = "20261211T000000Z";
        let directory = temp
            .path()
            .join("backups")
            .join(format!("hook-removal-{stamp}"));
        let copy = json!({"harness":"cursor","original_path":temp.path().join("settings"),"backup_path":directory.join("copy")});
        let rows = json!([{"harness":"cursor","adapter_uninstall":"ok","reasons":["hooks"]}]);
        let request = json!({
            "schema":SCHEMA,"op":"check-report","report_check":{
                "guard_home":temp.path(),
                "workflow":{"stamp":stamp,"now":"now","source":"caller",
                    "targets":[{"harness":"cursor","hook_count":1,"reasons":["hooks"]}],
                    "results":rows,"entries":[copy]},
                "report":{"status":"removed","dry_run":false,"reinstall_command":REINSTALL_COMMAND,
                    "harnesses":rows,"affected_harness_count":1,"removed_hook_count":1,
                    "remaining":[],"backup_dir":directory,"backups":[copy]}
            }
        });
        let run = |v: &Value| run_command(v.to_string().as_bytes());
        assert!(run(&request).is_ok());
        for (field, value) in [
            ("harnesses", json!([])),
            ("affected_harness_count", json!(false)),
            ("removed_hook_count", json!(2)),
            ("remaining", json!([{}])),
            ("backup_dir", Value::Null),
            ("backups", json!([{}])),
            ("backups", json!([copy, copy])),
        ] {
            let mut bad = request.clone();
            bad["report_check"]["report"][field] = value;
            assert!(run(&bad).is_err(), "{field}");
        }
        let mut lost = request;
        lost["report_check"]["transport_error"] = json!("timeout");
        assert!(run(&lost).is_err());
        lost["report_check"]["report"]["status"] = json!("partial");
        assert!(run(&lost).is_ok());
        assert!(!directory.exists());
    }
}
