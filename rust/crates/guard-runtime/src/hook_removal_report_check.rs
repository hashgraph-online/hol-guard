//! Read-only verification of a standalone finalizer reply. Never repeat backup finalization.
use super::{backup_directory, invalid, plan, FinishWorkflow, REINSTALL_COMMAND};
use serde_json::{json, Value};

pub(crate) const FEATURE: &str = "native-hook-removal-report-check-v1";

impl FinishWorkflow {
    pub(super) fn verify(&self, report: &Value) -> Result<(), String> {
        let mut progress = self.workflow.clone();
        progress.validate()?;
        let directory = backup_directory(&self.guard_home, &progress.stamp)?;
        let remaining = report["remaining"].as_array().ok_or_else(invalid)?;
        let copies = report["backups"].as_array().ok_or_else(invalid)?;
        let interrupted = self.transport_error.is_some() || self.advancement_error.is_some();
        if self.advancement_error.is_some() {
            progress.record_pending(None, false);
        } else if let Some(error) = &self.transport_error {
            progress.record_pending(Some(error), true);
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
        Ok(())
    }
}

#[cfg(test)]
mod tests {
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
        let mut work: FinishWorkflow = serde_json::from_value(json!({
                "guard_home":temp.path(),"home":temp.path(),"verify_report":true,
                "workflow":{"stamp":stamp,"now":"now","source":"caller",
                    "targets":[{"harness":"cursor","hook_count":1,"reasons":["hooks"]}],
                    "results":rows,"entries":[copy]}
        }))
        .unwrap();
        let mut report = json!({"status":"removed","dry_run":false,"reinstall_command":REINSTALL_COMMAND,
                    "harnesses":rows,"affected_harness_count":1,"removed_hook_count":1,
                    "remaining":[],"backup_dir":directory,"backups":[copy]});
        assert!(work.verify(&report).is_ok());
        for (field, value) in [
            ("harnesses", json!([])),
            ("affected_harness_count", json!(false)),
            ("removed_hook_count", json!(2)),
            ("remaining", json!([{}])),
            ("backup_dir", Value::Null),
            ("backups", json!([{}])),
            ("backups", json!([copy, copy])),
        ] {
            let mut bad = report.clone();
            bad[field] = value;
            assert!(work.verify(&bad).is_err(), "{field}");
        }
        work.transport_error = Some("timeout".to_owned());
        assert!(work.verify(&report).is_err());
        report["status"] = json!("partial");
        assert!(work.verify(&report).is_ok());
        assert!(!directory.exists());
    }
}
