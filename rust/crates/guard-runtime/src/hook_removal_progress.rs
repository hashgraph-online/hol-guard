//! Keep the cross-harness removal ledger in the same runtime as each target.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use super::{absolute, backup, invalid, plan, REINSTALL_COMMAND};

#[path = "hook_removal_report_check.rs"]
pub(crate) mod report_check;

#[path = "hook_removal_progress_receipt.rs"]
pub(crate) mod receipt;

const MAX_HARNESSES: usize = 64;
pub(crate) const FEATURE: &str = "native-hook-removal-workflow-v1";
pub(crate) const NEXT_TARGET_FEATURE: &str = "native-hook-removal-next-target-v1";
pub(crate) const ABANDONED_REPORT_FEATURE: &str = "native-hook-removal-abandoned-report-v1";

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Target {
    harness: String,
    reasons: Vec<String>,
    hook_count: u64,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Progress {
    pub(crate) stamp: String,
    pub(crate) now: String,
    pub(crate) source: String,
    targets: Vec<Target>,
    #[serde(default)]
    results: Vec<Map<String, Value>>,
    #[serde(default)]
    entries: Vec<backup::BackupEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FinishWorkflow {
    pub(super) workflow: Progress,
    pub(super) home: String,
    pub(super) workspace: Option<String>,
    pub(super) guard_home: String,
    pub(super) transport_error: Option<String>,
    pub(super) advancement_error: Option<String>,
    #[serde(default)]
    pub(super) verify_report: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AbandonedWorkflow {
    pub(super) abandoned_workflow: Progress,
    pub(super) guard_home: String,
    pub(super) unanswered: Option<UnansweredTarget>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UnansweredTarget {
    pub(super) harness: String,
    pub(super) error: String,
}

pub(super) fn finish(work: &FinishWorkflow) -> Result<Value, String> {
    work.workflow.validate()?;
    let home = absolute(&work.home)?;
    let workspace = work.workspace.as_deref().map(absolute).transpose()?;
    let backup_dir = backup_directory(&work.guard_home, &work.workflow.stamp)?;
    let mut progress = work.workflow.clone();
    if let Some(error) = &work.advancement_error {
        if error.is_empty() || work.transport_error.is_some() {
            return Err(invalid());
        }
        // No target write was in flight when the launcher lost progress.
        progress.record_pending(None, false);
    }
    let mut report = progress.finish(
        &home,
        workspace.as_deref(),
        &backup_dir,
        work.transport_error
            .as_deref()
            .or(work.advancement_error.as_deref()),
    )?;
    if let Some(error) = &work.advancement_error {
        report["workflow_error"] = json!(error);
    }
    if work.verify_report {
        return report_check::verified_reply(work, report);
    }
    Ok(report)
}

/// Report the acknowledged prefix when finishing gave no answer. This only
/// observes known backup entries and never resumes or finalizes removal.
pub(super) fn abandoned(work: &AbandonedWorkflow) -> Result<Value, String> {
    let mut progress = work.abandoned_workflow.clone();
    progress.validate()?;
    let error = if let Some(unanswered) = &work.unanswered {
        if progress.next_harness() != Some(unanswered.harness.as_str())
            || unanswered.error.is_empty()
        {
            return Err(invalid());
        }
        Some(unanswered.error.as_str())
    } else {
        None
    };
    let backup_dir = backup_directory(&work.guard_home, &progress.stamp)?;
    let acknowledged_count = progress.results.len();
    progress.record_pending(error, false);
    let acknowledged: BTreeSet<_> = progress
        .targets
        .iter()
        .take(acknowledged_count)
        .map(|target| target.harness.as_str())
        .collect();
    let backups: Vec<_> = progress
        .entries
        .iter()
        .filter(|entry| {
            let copy = Path::new(&entry.backup_path);
            acknowledged.contains(entry.harness.as_str())
                && Path::new(&entry.original_path).is_absolute()
                && copy.parent() == Some(backup_dir.as_path())
                && copy
                    .symlink_metadata()
                    .is_ok_and(|metadata| metadata.is_file())
        })
        .map(plan::ReportedBackup::from)
        .collect();
    let remaining: Vec<_> = progress.targets.iter().map(|target| {
        json!({ "harness": target.harness, "path": "", "hook_count": target.hook_count })
    }).collect();
    let affected_count = progress
        .results
        .iter()
        .filter(|result| result.get("adapter_uninstall").and_then(Value::as_str) == Some("ok"))
        .count();
    Ok(json!({
        "dry_run": false,
        "status": "partial",
        "harnesses": progress.results,
        "reinstall_command": REINSTALL_COMMAND,
        "removed_hook_count": 0,
        "affected_harness_count": affected_count,
        "remaining": remaining,
        "backup_dir": backup_dir,
        "backups": backups,
    }))
}

fn backup_directory(guard_home: &str, stamp: &str) -> Result<PathBuf, String> {
    Ok(absolute(guard_home)?
        .join("backups")
        .join(format!("hook-removal-{stamp}")))
}

pub(crate) fn valid_stamp(stamp: &str) -> bool {
    stamp.split_once('T').is_some_and(|(date, clock)| {
        (5..=8).contains(&date.len())
            && date.bytes().all(|byte| byte.is_ascii_digit())
            && clock.strip_suffix('Z').is_some_and(|time| {
                time.len() == 6 && time.bytes().all(|byte| byte.is_ascii_digit())
            })
    })
}

impl Progress {
    pub(super) fn initial_harnesses(&self) -> Result<impl ExactSizeIterator<Item = &str>, String> {
        self.validate()?;
        if !self.results.is_empty() || !self.entries.is_empty() {
            return Err(invalid());
        }
        Ok(self.targets.iter().map(|target| target.harness.as_str()))
    }

    pub(crate) fn decode(value: Value) -> Result<Self, String> {
        let state: Self = serde_json::from_value(value).map_err(|_| invalid())?;
        state.validate()?;
        Ok(state)
    }

    fn validate(&self) -> Result<(), String> {
        let state = self;
        let unique = state
            .targets
            .iter()
            .map(|row| &row.harness)
            .collect::<BTreeSet<_>>();
        let count = state
            .targets
            .iter()
            .try_fold(0_u64, |count, row| count.checked_add(row.hook_count));
        if !valid_stamp(&state.stamp)
            || state.targets.is_empty()
            || state.targets.len() > MAX_HARNESSES
            || unique.len() != state.targets.len()
            || state.targets.iter().any(|target| target.harness.is_empty())
            || count.is_none()
            || state.results.len() > state.targets.len()
            || state.entries.len() > backup::MAX_FINALIZE_ENTRIES
            || state
                .results
                .iter()
                .zip(&state.targets)
                .any(|(result, target)| {
                    result.get("harness").and_then(Value::as_str) != Some(target.harness.as_str())
                        || !matches!(
                            result.get("adapter_uninstall").and_then(Value::as_str),
                            Some("ok" | "error" | "skipped")
                        )
                })
        {
            return Err(invalid());
        }
        Ok(())
    }

    /// An older resident only executes individual targets. Check its acknowledged
    /// prefix before issuing another write and keep the same shared-file exclusions.
    pub(super) fn target_request(&self, answer: Option<&Value>) -> Result<Value, String> {
        self.validate()?;
        if let Some(answer) = answer {
            let mut reply = self.clone().advance(answer.clone())?;
            let advanced = Self::decode(reply["workflow"].take())?;
            return advanced.target_request(None);
        }
        let acknowledged: BTreeSet<_> = self
            .targets
            .iter()
            .take(self.results.len())
            .map(|row| row.harness.as_str())
            .collect();
        if self
            .entries
            .iter()
            .any(|entry| !acknowledged.contains(entry.harness.as_str()))
            || self.skip().len() != self.entries.len()
        {
            return Err(invalid());
        }
        Ok(json!({
            "next_harness": self.next_harness(),
            "workflow": self,
            "skip": self.skip(),
        }))
    }

    pub(crate) fn next_harness(&self) -> Option<&str> {
        self.targets
            .get(self.results.len())
            .map(|target| target.harness.as_str())
    }

    pub(crate) fn skip(&self) -> Vec<&str> {
        self.entries
            .iter()
            .map(|entry| entry.original_path.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub(crate) fn advance(mut self, answer: Value) -> Result<Value, String> {
        let target = self.targets.get(self.results.len()).ok_or_else(invalid)?;
        let entries: Vec<backup::BackupEntry> =
            serde_json::from_value(answer["backups"].clone()).map_err(|_| invalid())?;
        let result = answer["result"].as_object().ok_or_else(invalid)?;
        if self.entries.len() + entries.len() > backup::MAX_FINALIZE_ENTRIES
            || entries.iter().any(|entry| entry.harness != target.harness)
            || !matches!(
                result.get("adapter_uninstall").and_then(Value::as_str),
                Some("ok" | "error" | "skipped")
            )
        {
            return Err(invalid());
        }
        self.entries.extend(entries);
        self.results.push(result_for(target, result.clone()));
        Ok(json!({"next_harness": self.next_harness(), "workflow": self}))
    }

    pub(crate) fn finish(
        mut self,
        home: &Path,
        workspace: Option<&Path>,
        backup_dir: &Path,
        lost_reply: Option<&str>,
    ) -> Result<Value, String> {
        if lost_reply.is_some() {
            self.record_pending(lost_reply, true);
        }
        if self.next_harness().is_some() {
            return Err(invalid());
        }
        let outcomes = self
            .targets
            .iter()
            .zip(&self.results)
            .map(|(target, result)| {
                json!({
                    "harness": target.harness, "hook_count": target.hook_count,
                    "adapter_uninstall": result.get("adapter_uninstall"),
                })
            })
            .collect::<Vec<_>>();
        let request = serde_json::from_value(json!({
            "report": {"home": home, "workspace": workspace, "outcomes": outcomes},
            "harnesses": self.results, "backup_dir": backup_dir, "entries": self.entries,
            "stamp": self.stamp, "retain_existing": lost_reply.is_some(),
        }))
        .map_err(|_| invalid())?;
        plan::finish(&request)
    }

    fn record_pending(&mut self, error: Option<&str>, include_sweep_error: bool) {
        let mut pending = self.targets.iter().skip(self.results.len());
        if let Some((target, error)) =
            error.and_then(|error| pending.next().map(|target| (target, error)))
        {
            let mut failure = Map::from_iter([
                ("adapter_uninstall".to_owned(), json!("error")),
                ("adapter_error".to_owned(), json!(error)),
            ]);
            if include_sweep_error {
                failure.insert("swept_hook_count".to_owned(), json!(0));
                failure.insert("sweep_errors".to_owned(), json!(["runtime_unavailable"]));
            }
            self.results.push(result_for(target, failure));
        }
        self.results.extend(pending.map(|target| {
            result_for(
                target,
                Map::from_iter([
                    ("adapter_uninstall".to_owned(), json!("skipped")),
                    (
                        "backup_error".to_owned(),
                        json!("previous native hook removal result unavailable"),
                    ),
                ]),
            )
        }));
    }
}

fn result_for(target: &Target, mut result: Map<String, Value>) -> Map<String, Value> {
    result.insert("harness".to_owned(), json!(target.harness));
    result.insert("reasons".to_owned(), json!(target.reasons));
    result
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn older_resident_receives_only_the_next_target_and_sorted_exclusions() {
        let mut request = json!({
            "schema": super::super::SCHEMA, "op":"next-target",
            "next_target":{
                "stamp":"20261211T000000Z","now":"now","source":"default",
                "targets":[
                    {"harness":"codex","reasons":["managed_install"],"hook_count":1},
                    {"harness":"cursor","reasons":["hooks"],"hook_count":2}
                ],
                "results":[{"harness":"codex","adapter_uninstall":"ok"}],
                "entries":[
                    {"harness":"codex","original_path":"z","backup_path":"copy1"},
                    {"harness":"codex","original_path":"a","backup_path":"copy2"}
                ]
            }
        });
        let run = |value: &Value| super::super::run_command(value.to_string().as_bytes());
        let reply: Value = serde_json::from_slice(&run(&request).unwrap()).unwrap();
        assert_eq!(reply["next_harness"], "cursor");
        assert_eq!(reply["skip"], json!(["a", "z"]));
        let mut completed = request.clone();
        completed["target_answer"] = json!({"result":{"adapter_uninstall":"ok"},"backups":[]});
        let reply: Value = serde_json::from_slice(&run(&completed).unwrap()).unwrap();
        assert_eq!(reply["next_harness"], Value::Null);
        assert_eq!(reply["workflow"]["results"][1]["harness"], "cursor");
        completed["target_answer"]["result"]["adapter_uninstall"] = json!("invalid");
        assert!(run(&completed).is_err());
        request["next_target"]["entries"][0]["harness"] = json!("cursor");
        assert!(run(&request).is_err());
        request["next_target"]["entries"][0]["harness"] = json!("codex");
        request["next_target"]["entries"][0]["original_path"] = json!("a");
        assert!(run(&request).is_err());
        request["next_target"]["entries"] = json!([]);
        request["next_target"]["results"][0]["harness"] = json!("cursor");
        assert!(run(&request).is_err());
    }

    #[test]
    fn ordered_workflow_keeps_the_first_backup_after_an_unanswered_target() {
        let root = tempfile::tempdir().unwrap();
        let guard_home = root.path().join("guard");
        let directory = guard_home.join("backups/hook-removal-20261211T000000Z");
        let original = root.path().join("settings.json");
        fs::create_dir_all(directory.parent().unwrap()).unwrap();
        fs::write(&original, "{}").unwrap();
        let original_path = original.to_str().unwrap().to_owned();
        let entries = backup::copy_candidates(
            &directory,
            "claude-code",
            std::slice::from_ref(&original_path),
            &[],
            true,
        )
        .unwrap();
        let saved_copy = entries["entries"][0]["backup_path"].as_str().unwrap();
        let targets = ["claude-code", "codex", "cursor"].map(
            |harness| json!({"harness": harness, "reasons": ["managed_install"], "hook_count": 1}),
        );
        let state = Progress::decode(json!({
            "stamp": "20261211T000000Z", "now": "2026-12-11T00:00:00+00:00", "source": "default",
            "targets": targets,
        }))
        .unwrap();
        assert_eq!(state.next_harness(), Some("claude-code"));
        let mut reply = state
            .advance(json!({"backups": entries["entries"], "result": {"adapter_uninstall": "ok"}}))
            .unwrap();
        assert_eq!(reply["next_harness"], "codex");
        let state = Progress::decode(reply["workflow"].take()).unwrap();
        assert_eq!(state.skip(), vec![original_path.as_str()]);
        let report = state
            .clone()
            .finish(root.path(), None, &directory, Some("reply lost"))
            .unwrap();
        assert_eq!(report["status"], "partial");
        assert_eq!(report["harnesses"][1]["adapter_uninstall"], "error");
        assert_eq!(report["harnesses"][2]["adapter_uninstall"], "skipped");
        assert_eq!(report["backups"][0]["backup_path"], saved_copy);
        assert_eq!(fs::read_to_string(saved_copy).unwrap(), "{}");
        let mut request = json!({
            "schema": super::super::SCHEMA,
            "op": "finish-report",
            "finish_report": {
                "abandoned_workflow": state,
                "guard_home": guard_home,
                "unanswered": {"harness": "codex", "error": "reply lost"},
            },
        });
        let run = |request: &Value| {
            let bytes = super::super::run_command(request.to_string().as_bytes())?;
            Ok::<Value, String>(serde_json::from_slice(&bytes).unwrap())
        };
        let interrupted = run(&json!({
            "schema": super::super::SCHEMA, "op": "finish-report",
            "finish_report": {
                "workflow": state, "guard_home": guard_home, "home": root.path(),
                "advancement_error": "plan lost"
            }
        }))
        .unwrap();
        assert_eq!(interrupted["status"], "partial");
        assert_eq!(interrupted["workflow_error"], "plan lost");
        assert_eq!(interrupted["harnesses"][1]["adapter_uninstall"], "skipped");
        assert_eq!(interrupted["backups"][0]["backup_path"], saved_copy);
        let abandoned = run(&request).unwrap();
        assert_eq!(abandoned["status"], "partial");
        assert_eq!(abandoned["harnesses"][0]["adapter_uninstall"], "ok");
        assert_eq!(abandoned["harnesses"][1]["adapter_error"], "reply lost");
        assert!(abandoned["harnesses"][1].get("sweep_errors").is_none());
        assert_eq!(abandoned["harnesses"][2]["adapter_uninstall"], "skipped");
        assert_eq!(abandoned["removed_hook_count"], 0);
        assert_eq!(abandoned["affected_harness_count"], 1);
        assert_eq!(abandoned["remaining"].as_array().unwrap().len(), 3);
        assert_eq!(abandoned["backups"], report["backups"]);
        assert!(!directory.join("manifest.json").exists());
        assert_eq!(fs::read_to_string(saved_copy).unwrap(), "{}");

        request["finish_report"]["unanswered"]["harness"] = json!("cursor");
        assert!(run(&request).is_err());
        request["finish_report"]["unanswered"] = Value::Null;
        assert_eq!(
            run(&request).unwrap()["harnesses"][1]["adapter_uninstall"],
            "skipped"
        );
        fs::remove_file(saved_copy).unwrap();
        assert_eq!(run(&request).unwrap()["backups"], json!([]));
        fs::create_dir(saved_copy).unwrap();
        assert_eq!(run(&request).unwrap()["backups"], json!([]));
        fs::remove_dir(saved_copy).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.path().join("missing-backup"), saved_copy).unwrap();
            assert_eq!(run(&request).unwrap()["backups"], json!([]));
            assert!(Path::new(saved_copy)
                .symlink_metadata()
                .unwrap()
                .is_symlink());
        }
        assert!(directory.is_dir());
    }
}
