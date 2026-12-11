//! Keep the cross-harness removal ledger in the same runtime as each target.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use super::{absolute, backup, invalid, plan};

const MAX_HARNESSES: usize = 64;
pub(crate) const FEATURE: &str = "native-hook-removal-workflow-v1";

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
    workflow: Progress,
    home: String,
    workspace: Option<String>,
    guard_home: String,
    transport_error: Option<String>,
}

pub(super) fn finish(work: &FinishWorkflow) -> Result<Value, String> {
    work.workflow.validate()?;
    let home = absolute(&work.home)?;
    let workspace = work.workspace.as_deref().map(absolute).transpose()?;
    let backup_dir = absolute(&work.guard_home)?
        .join("backups")
        .join(format!("hook-removal-{}", work.workflow.stamp));
    work.workflow.clone().finish(
        &home,
        workspace.as_deref(),
        &backup_dir,
        work.transport_error.as_deref(),
    )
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
        if let Some(error) = lost_reply {
            let mut remaining = self.targets.iter().skip(self.results.len());
            if let Some(target) = remaining.next() {
                self.results.push(result_for(
                    target,
                    json!({
                        "adapter_uninstall": "error", "adapter_error": error,
                        "swept_hook_count": 0, "sweep_errors": ["runtime_unavailable"],
                    })
                    .as_object()
                    .ok_or_else(invalid)?
                    .clone(),
                ));
            }
            for target in remaining {
                self.results.push(result_for(target, json!({
                    "adapter_uninstall": "skipped", "backup_error": "previous native hook removal result unavailable",
                }).as_object().ok_or_else(invalid)?.clone()));
            }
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
            .finish(root.path(), None, &directory, Some("reply lost"))
            .unwrap();
        assert_eq!(report["status"], "partial");
        assert_eq!(report["harnesses"][1]["adapter_uninstall"], "error");
        assert_eq!(report["harnesses"][2]["adapter_uninstall"], "skipped");
        assert_eq!(report["backups"][0]["backup_path"], saved_copy);
        assert_eq!(fs::read_to_string(saved_copy).unwrap(), "{}");
    }
}
