//! A single-use attempt receipt in the removal's existing backup scope.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{abandoned, absolute, invalid, AbandonedWorkflow, Progress};
use crate::runner_authority_op::ERR_INVALID;

pub(crate) const FEATURE: &str = "native-hook-removal-progress-receipt-v1";
const SCHEMA: &str = "hol-guard.hook-removal-progress-receipt.v1";
const MAX_BYTES: u64 = 1024 * 1024;
pub(crate) const UNAVAILABLE: &str = "hook_removal_progress_receipt_unavailable";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecoverWorkflow {
    receipt_workflow: Progress,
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
    name: String,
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
            || state.next_harness().is_none()
            || !guard_home.is_absolute()
            || !home.is_absolute()
            || workspace.is_some_and(|path| !path.is_absolute())
        {
            return Err(ERR_INVALID);
        }
        let root = guard_home.canonicalize().map_err(|_| UNAVAILABLE)?;
        let directory = root
            .join("backups")
            .join(format!("hook-removal-{}", state.stamp));
        let name = format!(".progress-{id}-{}.json", state.results.len());
        let input = serde_json::to_vec(&json!({
            "schema": SCHEMA, "id": id, "guard_home": root, "home": home,
            "workspace": workspace, "workflow": state,
        }))
        .map_err(|_| ERR_INVALID)?;
        let binding = hex::encode(Sha256::digest(input));
        Ok(Self {
            root,
            directory,
            name,
            binding,
        })
    }
}

pub(crate) struct Claim {
    file: File,
    binding: String,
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
    let receipt = Receipt::new(id, state, guard_home, home, workspace)?;
    let file = claim_file(&receipt).map_err(|_| UNAVAILABLE)?;
    Ok(Claim {
        file,
        binding: receipt.binding,
    })
}

impl Claim {
    pub(crate) fn complete(mut self, answer: Value) -> Result<(), &'static str> {
        let bytes = serde_json::to_vec(&Record {
            binding: self.binding,
            answer,
        })
        .map_err(|_| ERR_INVALID)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(UNAVAILABLE);
        }
        self.file
            .write_all(&bytes)
            .and_then(|()| self.file.sync_all())
            .map_err(|_| UNAVAILABLE)
    }
}

/// Reconcile the receipt with exactly the last acknowledged prefix. This
/// never acquires a claim or continues the workflow.
pub(crate) fn recover(work: &RecoverWorkflow) -> Result<Value, String> {
    let state = &work.receipt_workflow;
    state.validate()?;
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
    let file = read_file(&receipt).map_err(|_| UNAVAILABLE.to_owned())?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| UNAVAILABLE.to_owned())?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(invalid());
    }
    let record: Record = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if record.binding != receipt.binding {
        return Err(invalid());
    }
    let mut advanced = state.clone().advance(record.answer)?;
    abandoned(&AbandonedWorkflow {
        abandoned_workflow: Progress::decode(advanced["workflow"].take())?,
        guard_home: work.guard_home.clone(),
        unanswered: None,
    })
}

#[cfg(unix)]
fn directory(receipt: &Receipt, create: bool) -> io::Result<File> {
    use nix::fcntl::{open, openat, OFlag};
    use nix::sys::stat::{mkdirat, Mode};
    use std::os::unix::fs::MetadataExt;

    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let uid = nix::unistd::geteuid().as_raw();
    let mut parent = File::from(open(&receipt.root, flags, Mode::empty())?);
    let relative = receipt
        .directory
        .strip_prefix(&receipt.root)
        .map_err(io::Error::other)?;
    for component in relative.components() {
        let parent_status = parent.metadata()?;
        if parent_status.uid() != uid || parent_status.mode() & 0o022 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if create {
            match mkdirat(
                &parent,
                component.as_os_str(),
                Mode::from_bits_truncate(0o700),
            ) {
                Ok(()) => parent.sync_all()?,
                Err(nix::errno::Errno::EEXIST) => (),
                Err(error) => return Err(error.into()),
            }
        }
        parent = File::from(openat(
            &parent,
            component.as_os_str(),
            flags,
            Mode::empty(),
        )?);
    }
    let status = parent.metadata()?;
    if status.uid() != uid || status.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(parent)
}

#[cfg(unix)]
fn claim_file(receipt: &Receipt) -> io::Result<File> {
    use nix::fcntl::{openat, OFlag};
    use nix::sys::stat::Mode;

    let parent = directory(receipt, true)?;
    let flags =
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let file = File::from(openat(
        &parent,
        receipt.name.as_str(),
        flags,
        Mode::from_bits_truncate(0o600),
    )?);
    file.sync_all()?;
    parent.sync_all()?;
    Ok(file)
}

#[cfg(unix)]
fn read_file(receipt: &Receipt) -> io::Result<File> {
    use nix::fcntl::{openat, OFlag};
    use nix::sys::stat::Mode;
    use std::os::unix::fs::MetadataExt;

    let parent = directory(receipt, false)?;
    let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK;
    let file = File::from(openat(
        &parent,
        receipt.name.as_str(),
        flags,
        Mode::empty(),
    )?);
    let status = file.metadata()?;
    if !status.is_file()
        || status.uid() != nix::unistd::geteuid().as_raw()
        || status.mode() & 0o077 != 0
        || status.nlink() != 1
        || status.len() > MAX_BYTES
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;

    use super::*;
    use crate::harness_adapter::dispatch;
    use crate::hook_removal_sweep::{run_command, SCHEMA as WIRE_SCHEMA};

    #[test]
    fn reads_an_applied_step_once_and_leaves_a_stopped_attempt_unknown() {
        let temp = tempfile::tempdir().unwrap();
        let guard = temp.path().join("guard");
        let home = temp.path().join("home");
        let config = home.join(".claude/settings.json");
        fs::create_dir(&guard).unwrap();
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
        assert!(recover(&read).is_err());
        let stopped_id = "1123456789abcdef0123456789abcdef";
        let stopped = claim(stopped_id, &state, &guard, &home, None).unwrap();
        read["finish_report"]["receipt_id"] = json!(stopped_id);
        assert!(recover(&read).is_err());
        drop(stopped);
        assert!(claim(stopped_id, &state, &guard, &home, None).is_err());

        let _lost = dispatch(&step).unwrap();
        assert_eq!(dispatch(&step), Err(UNAVAILABLE));
        read["finish_report"]["receipt_id"] = json!(id);
        let report = recover(&read).unwrap();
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

#[cfg(windows)]
fn claim_file(receipt: &Receipt) -> io::Result<File> {
    use crate::resident_state::{ensure_private_directory_under, private_file};

    ensure_private_directory_under(&receipt.directory, &receipt.root, true)
        .map_err(io::Error::other)?;
    let file = private_file(&receipt.directory.join(&receipt.name), true, &receipt.root)
        .map_err(io::Error::other)?;
    file.sync_all()?;
    Ok(file)
}

#[cfg(windows)]
fn read_file(receipt: &Receipt) -> io::Result<File> {
    use std::ffi::OsStr;

    use crate::resident_state::verify_windows_private_file;
    use guard_runtime_windows_process::{bind_readonly_directory, is_single_link_handle};

    let parent = bind_readonly_directory(&receipt.directory)?;
    verify_windows_private_file(parent.handle()).map_err(io::Error::other)?;
    let file = parent.open_private_file(OsStr::new(&receipt.name))?;
    verify_windows_private_file(&file).map_err(io::Error::other)?;
    if !is_single_link_handle(&file)? || file.metadata()?.len() > MAX_BYTES {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}
