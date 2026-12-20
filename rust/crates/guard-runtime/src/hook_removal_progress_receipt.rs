//! A single-use attempt and its recoverable answer, outside the backup tree.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{abandoned, absolute, invalid, AbandonedWorkflow, Progress};
use crate::runner_authority_op::ERR_INVALID;

#[path = "hook_removal_progress_receipt_files.rs"]
mod files;
#[path = "hook_removal_progress_receipt_interrupted.rs"]
mod interruption;
pub(crate) use interruption::interrupted;
pub(in super::super) use interruption::{observe_interrupted, InterruptedReport};

pub(crate) const FEATURE: &str = "native-hook-removal-progress-receipt-v1";
pub(crate) const ACK_FEATURE: &str = "native-hook-removal-receipt-ack-v1";
pub(crate) const INTERRUPTED_FEATURE: &str = "native-hook-removal-interrupted-report-v1";
const SCHEMA: &str = "hol-guard.hook-removal-progress-receipt.v1";
const MAX_BYTES: u64 = 1024 * 1024;
pub(crate) const UNAVAILABLE: &str = "hook_removal_progress_receipt_unavailable";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecoverWorkflow {
    pub(in super::super) receipt_workflow: Progress,
    pub(in super::super) receipt_id: String,
    pub(in super::super) guard_home: String,
    pub(in super::super) home: String,
    pub(in super::super) workspace: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InterruptedWorkflow {
    pub(in super::super) interrupted_workflow: RecoverWorkflow,
    pub(in super::super) transport_error: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RetireWorkflow {
    retired_workflow: Progress,
    receipt_id: String,
    guard_home: String,
    home: String,
    workspace: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    binding: String,
    answer: Value,
}

struct Receipt {
    root: PathBuf,
    directory: PathBuf,
    prefix: String,
    step: usize,
    binding: String,
}

impl Receipt {
    fn new(
        id: &str,
        state: &Progress,
        guard_home: &Path,
        home: &Path,
        workspace: Option<&Path>,
    ) -> Result<Self, &'static str> {
        if id.len() != 32
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || !guard_home.is_absolute()
            || !home.is_absolute()
            || workspace.is_some_and(|path| !path.is_absolute())
        {
            return Err(ERR_INVALID);
        }
        let root = guard_home.canonicalize().map_err(|_| UNAVAILABLE)?;
        let directory = root.join("hook-removal-receipts");
        let prefix = format!("{}-{id}", state.stamp);
        let input = serde_json::to_vec(&json!({
            "schema": SCHEMA, "id": id, "guard_home": root, "home": home,
            "workspace": workspace, "workflow": state,
        }))
        .map_err(|_| ERR_INVALID)?;
        let binding = hex::encode(Sha256::digest(input));
        Ok(Self {
            root,
            directory,
            prefix,
            step: state.results.len(),
            binding,
        })
    }

    fn step_name(&self, step: usize, kind: &str) -> String {
        format!("{}-{step}.{kind}", self.prefix)
    }

    fn retired_name(&self) -> String {
        format!("{}.retired", self.prefix)
    }
}

pub(crate) struct Claim {
    receipt: Receipt,
    directory: files::Directory,
}

/// The empty exclusive file is an attempt, never evidence of an outcome. It
/// stays in place after an error or a disconnect so a duplicate cannot reapply.
pub(crate) fn claim(
    id: &str,
    state: &Progress,
    guard_home: &Path,
    home: &Path,
    workspace: Option<&Path>,
) -> Result<Claim, &'static str> {
    if state.next_harness().is_none() {
        return Err(ERR_INVALID);
    }
    let receipt = Receipt::new(id, state, guard_home, home, workspace)?;
    let directory = files::directory(&receipt, true).map_err(|_| UNAVAILABLE)?;
    require_active(&receipt, &directory).map_err(|_| UNAVAILABLE)?;
    write_file(
        &receipt,
        &directory,
        &receipt.step_name(receipt.step, "attempt"),
        b"",
    )
    .map_err(|_| UNAVAILABLE)?;
    Ok(Claim { receipt, directory })
}

impl Claim {
    pub(crate) fn complete(self, answer: Value) -> Result<(), &'static str> {
        let Self { receipt, directory } = self;
        let bytes = serde_json::to_vec(&Record {
            binding: receipt.binding.clone(),
            answer,
        })
        .map_err(|_| ERR_INVALID)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(UNAVAILABLE);
        }
        // Only the completion marker makes the data readable by recovery.
        write_file(
            &receipt,
            &directory,
            &receipt.step_name(receipt.step, "data"),
            &bytes,
        )
        .and_then(|()| {
            write_file(
                &receipt,
                &directory,
                &receipt.step_name(receipt.step, "complete"),
                b"",
            )
        })
        .map_err(|_| UNAVAILABLE)
    }
}

fn write_file(
    receipt: &Receipt,
    directory: &files::Directory,
    name: &str,
    bytes: &[u8],
) -> io::Result<()> {
    let mut file = files::create_file(receipt, directory, name)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    files::sync_directory(directory)
}

fn require_active(receipt: &Receipt, directory: &files::Directory) -> io::Result<()> {
    match files::read_file(directory, &receipt.retired_name()) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(io::ErrorKind::PermissionDenied.into()),
    }
}

/// Reconcile the receipt with exactly the last acknowledged prefix. This
/// never acquires a claim or continues the workflow.
pub(crate) fn recover(work: &RecoverWorkflow) -> Result<Value, String> {
    abandoned(&AbandonedWorkflow {
        abandoned_workflow: acknowledged_successor(work)?,
        guard_home: work.guard_home.clone(),
        unanswered: None,
    })
}

pub(in super::super) fn acknowledged_successor(work: &RecoverWorkflow) -> Result<Progress, String> {
    let state = &work.receipt_workflow;
    state.validate()?;
    if state.next_harness().is_none() {
        return Err(invalid());
    }
    let guard_home = absolute(&work.guard_home)?;
    let home = absolute(&work.home)?;
    let workspace = work.workspace.as_deref().map(absolute).transpose()?;
    let receipt = Receipt::new(
        &work.receipt_id,
        state,
        &guard_home,
        &home,
        workspace.as_deref(),
    )
    .map_err(str::to_owned)?;
    let directory = files::directory(&receipt, false).map_err(|_| UNAVAILABLE.to_owned())?;
    let record = read_record(&receipt, &directory)?;
    let mut advanced = state.clone().advance(record.answer)?;
    Progress::decode(advanced["workflow"].take())
}

fn read_record(receipt: &Receipt, directory: &files::Directory) -> Result<Record, String> {
    require_active(receipt, directory).map_err(|_| UNAVAILABLE.to_owned())?;
    for marker in ["attempt", "complete"] {
        let file = files::read_file(directory, &receipt.step_name(receipt.step, marker))
            .map_err(|_| UNAVAILABLE.to_owned())?;
        if file.metadata().map_err(|_| UNAVAILABLE.to_owned())?.len() != 0 {
            return Err(invalid());
        }
        // The Windows private file opener returns a writable handle. Flush
        // the issued write-through marker again before recovering its data.
        #[cfg(windows)]
        file.sync_all().map_err(|_| UNAVAILABLE.to_owned())?;
    }
    let file = files::read_file(directory, &receipt.step_name(receipt.step, "data"))
        .map_err(|_| UNAVAILABLE.to_owned())?;
    let bytes = bounded_content(file).map_err(|_| UNAVAILABLE.to_owned())?;
    let record: Record = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if record.binding != receipt.binding {
        return Err(invalid());
    }
    // Data was synced before the marker was issued. If the publisher did
    // not settle the marker's directory update, recovery must settle it.
    files::sync_directory(directory).map_err(|_| UNAVAILABLE.to_owned())?;
    require_active(receipt, directory).map_err(|_| UNAVAILABLE.to_owned())?;
    Ok(record)
}

fn bounded_content(file: File) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

/// Bind the final state to the same roots and receipt ID as its individual steps.
pub(in super::super) fn completion_binding(work: &RecoverWorkflow) -> Result<String, String> {
    let state = &work.receipt_workflow;
    state.validate()?;
    if state.next_harness().is_some() || state.results.is_empty() {
        return Err(invalid());
    }
    Receipt::new(
        &work.receipt_id,
        state,
        &absolute(&work.guard_home)?,
        &absolute(&work.home)?,
        work.workspace
            .as_deref()
            .map(absolute)
            .transpose()?
            .as_deref(),
    )
    .map(|receipt| receipt.binding)
    .map_err(str::to_owned)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConfirmedWorkflow {
    initial: RecoverWorkflow,
    acknowledgement: String,
}

/// Reconstruct the exact result from the original request and durable receipts.
/// Never redispatch a target or rerun finalization during acknowledgement.
pub(crate) fn confirm(work: &ConfirmedWorkflow) -> Result<Value, String> {
    let initial = &work.initial;
    let steps = initial.receipt_workflow.initial_harnesses()?.len();
    let mut cursor = initial.clone();
    for _ in 0..steps {
        cursor.receipt_workflow = acknowledged_successor(&cursor)?;
    }
    if completion_binding(&cursor)? != work.acknowledgement {
        return Err(invalid());
    }
    retire(&RetireWorkflow {
        retired_workflow: cursor.receipt_workflow,
        receipt_id: cursor.receipt_id,
        guard_home: cursor.guard_home,
        home: cursor.home,
        workspace: cursor.workspace,
    })
}

/// An acknowledged finish may retire result data. The no-replay tombstones
/// stay for the lifetime of this Guard home, including when cleanup stops.
pub(crate) fn retire(work: &RetireWorkflow) -> Result<Value, String> {
    let state = &work.retired_workflow;
    state.validate()?;
    if state.next_harness().is_some() {
        return Err(invalid());
    }
    let mut prior = state.clone();
    prior.results.pop();
    let last_target = prior.next_harness().ok_or_else(invalid)?.to_owned();
    prior.entries.retain(|entry| entry.harness != last_target);
    let guard_home = absolute(&work.guard_home)?;
    let home = absolute(&work.home)?;
    let workspace = work.workspace.as_deref().map(absolute).transpose()?;
    let receipt = Receipt::new(
        &work.receipt_id,
        &prior,
        &guard_home,
        &home,
        workspace.as_deref(),
    )
    .map_err(str::to_owned)?;
    let directory = files::directory(&receipt, false).map_err(|_| UNAVAILABLE.to_owned())?;
    let record = read_record(&receipt, &directory)?;
    if prior.advance(record.answer)?["workflow"] != json!(state) {
        return Err(invalid());
    }
    write_file(&receipt, &directory, &receipt.retired_name(), b"")
        .map_err(|_| UNAVAILABLE.to_owned())?;
    for step in 0..state.results.len() {
        for kind in ["complete", "data"] {
            let name = receipt.step_name(step, kind);
            if let Ok(file) = files::read_file(&directory, &name) {
                if let Ok(bytes) = bounded_content(file) {
                    let _ = files::remove_file(&directory, &name, &bytes);
                }
            }
        }
    }
    files::sync_directory(&directory).map_err(|_| UNAVAILABLE.to_owned())?;
    Ok(json!({"retired": true}))
}

#[cfg(test)]
mod tests {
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
        confirmed["finish_report"]["acknowledgement"] =
            json!(completion_binding(&completed).unwrap());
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
        let interrupted_report =
            |read: &Value| {
                recover(&json!({"schema": WIRE_SCHEMA, "op": "finish-report", "finish_report": {
                "interrupted_workflow": read["finish_report"], "transport_error": "reply lost"
            }})).unwrap()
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
}
