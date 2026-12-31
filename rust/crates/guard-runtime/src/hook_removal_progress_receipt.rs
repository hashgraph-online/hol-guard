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
    pub(in super::super) initial: RecoverWorkflow,
    pub(in super::super) acknowledgement: String,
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
#[path = "hook_removal_progress_receipt_tests.rs"]
mod tests;
