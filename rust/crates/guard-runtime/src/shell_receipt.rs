//! Host receipts for Guard's shell shim (GSB-T046, ADR 0028).
//!
//! When Guard's hook lets a call run on the host for a harness whose shell
//! is the shim, it leaves a receipt for that exact call. The shim runs a call
//! on the host only when it can take the matching receipt; every other call
//! goes to the box. A receipt is:
//!
//! - bound by digest to the harness, the session that issued it, the
//!   directory the call runs in and the call's text, so it opens nothing
//!   else, not even the same call in another session of the same harness;
//! - used once: the shim takes it by removing it, and only one remover wins;
//! - short-lived: it is refused once it is older than [`LIFETIME_SECONDS`].
//!
//! The file is named by the digest and holds only the second it was issued,
//! so the store keeps no command text, path or value.

use std::fs::{DirBuilder, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// The receipt store under the Guard home.
pub(crate) const DIRECTORY: &str = "shell-receipts";
/// How long a receipt stays usable after the hook issues it.
pub(crate) const LIFETIME_SECONDS: u64 = 120;
const DOMAIN: &str = "guard-shell-receipt.v1";
const MAX_RECEIPT_BYTES: u64 = 32;
const MAX_PRUNED_ENTRIES: usize = 256;

/// The digest a receipt for `text` run by `harness` in `session` and `cwd`
/// is stored under. `cwd` is resolved first, so two spellings of one
/// directory share a key. A call with no session has no key, so it gets no
/// receipt and runs in the box.
pub(crate) fn key(harness: &str, session: &str, cwd: &Path, text: &str) -> Option<String> {
    if session.is_empty() || session.contains('\0') {
        return None;
    }
    let cwd = std::fs::canonicalize(cwd).ok()?;
    let mut hasher = Sha256::new();
    for part in [
        DOMAIN.as_bytes(),
        harness.as_bytes(),
        session.as_bytes(),
        cwd.to_str()?.as_bytes(),
    ] {
        hasher.update(part);
        hasher.update([0]);
    }
    hasher.update(text.as_bytes());
    Some(hex::encode(hasher.finalize()))
}

/// Leave a receipt for one host run of `text` by `harness` in `session` and
/// `cwd`, issued at `now` (seconds since the epoch). `None` when it could not
/// be written safely, in which case the shim sends the call to the box.
pub(crate) fn issue(
    guard_home: &Path,
    harness: &str,
    session: &str,
    cwd: &Path,
    text: &str,
    now: u64,
) -> Option<()> {
    let directory = private_directory(guard_home)?;
    prune(&directory, now);
    let name = key(harness, session, cwd, text)?;
    let path = directory.join(&name);
    // The receipt is written under a staging name and then linked into
    // place, so a concurrent prune or take never sees it half written.
    let staging = directory.join(format!(".{name}.{}.{now}", std::process::id()));
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&staging)
        .and_then(|mut file| file.write_all(now.to_string().as_bytes()))
        .and_then(|()| std::fs::hard_link(&staging, &path));
    let _ = std::fs::remove_file(&staging);
    written.ok()
}

/// A shell call the hook let run on the host: its text, the session that
/// issued it and the directory it runs in.
pub(crate) struct AllowedCall {
    text: String,
    session: String,
    cwd: String,
}

/// The shell call in `payload` when `result`, the edge verdict the answer
/// carries, is a plain allow. A review, a box requirement or a block names
/// no call, so the shim boxes it.
pub(crate) fn allowed_call(
    payload: &serde_json::Map<String, serde_json::Value>,
    result: Option<&serde_json::Value>,
) -> Option<AllowedCall> {
    let decision = result?.get("decision")?.as_str()?;
    if decision != "allow" {
        return None;
    }
    approved_call(payload)
}

/// The shell call in `payload`, for an answer that already settled it runs
/// on the host, such as an approval the user saved for it.
pub(crate) fn approved_call(
    payload: &serde_json::Map<String, serde_json::Value>,
) -> Option<AllowedCall> {
    // Only a shell tool's command is shell text; another tool that carries a
    // `command` field was not reviewed as one.
    let tool = payload.get("tool_name").and_then(serde_json::Value::as_str);
    if !guard_command::hook_adapter_envelope::is_shell_tool(tool) {
        return None;
    }
    Some(AllowedCall {
        text: payload
            .get("tool_input")?
            .get("command")?
            .as_str()?
            .to_owned(),
        session: payload.get("session_id")?.as_str()?.to_owned(),
        cwd: payload.get("cwd")?.as_str()?.to_owned(),
    })
}

/// Leave a host receipt for `call` when `harness`'s shell is Guard's shim.
/// Without an installed shim, or when the receipt cannot be written, nothing
/// is issued, and a shim boxes the call: a missed receipt costs a box run,
/// never a host run.
pub(crate) fn issue_for_shim(
    guard_home: &Path,
    harness: &str,
    call: &AllowedCall,
    now: u64,
) -> Option<()> {
    let named = !harness.is_empty() && !harness.contains(['/', '\\', '.']);
    let shim = guard_home
        .join(crate::shell_shim::SHIM_DIRECTORY)
        .join(harness);
    if !named || !shim.is_dir() {
        return None;
    }
    issue(
        guard_home,
        harness,
        &call.session,
        Path::new(&call.cwd),
        &call.text,
        now,
    )
}

thread_local! {
    /// Receipts for admissions recorded in the store write now awaiting its
    /// commit, published by [`settle`].
    static STAGED: std::cell::RefCell<Vec<(PathBuf, String, AllowedCall, u64)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Hold a receipt for `call` until the store write that recorded its
/// admission commits: a rolled-back admission must leave no host receipt.
pub(crate) fn stage_for_shim(guard_home: &Path, harness: &str, call: AllowedCall, now: u64) {
    STAGED.with(|staged| {
        staged
            .borrow_mut()
            .push((guard_home.to_path_buf(), harness.to_owned(), call, now));
    });
}

/// How many receipts are staged, for [`discard_since`] after a savepoint.
pub(crate) fn staged_mark() -> usize {
    STAGED.with(|staged| staged.borrow().len())
}

/// Drop the receipts staged after `mark`, whose savepoint rolled back.
pub(crate) fn discard_since(mark: usize) {
    STAGED.with(|staged| staged.borrow_mut().truncate(mark));
}

/// Publish the staged receipts when their write `committed`, else drop them.
pub(crate) fn settle(committed: bool) {
    let staged = STAGED.with(|staged| std::mem::take(&mut *staged.borrow_mut()));
    if committed {
        for (guard_home, harness, call, now) in staged {
            let _ = issue_for_shim(&guard_home, &harness, &call, now);
        }
    }
}

/// Take the receipt for `text` run by `harness` in `session` and `cwd`, if a
/// live one exists: `true` only when this caller removed a receipt Guard's
/// user owns that was issued no more than [`LIFETIME_SECONDS`] before `now`.
pub(crate) fn take(
    guard_home: &Path,
    harness: &str,
    session: &str,
    cwd: &Path,
    text: &str,
    now: u64,
) -> bool {
    let Some(directory) = existing_directory(guard_home) else {
        return false;
    };
    let Some(name) = key(harness, session, cwd, text) else {
        return false;
    };
    let path = directory.join(name);
    let issued = read_issued(&path);
    // Removal decides who used it; a receipt read but not removed by this
    // caller was used by another.
    if std::fs::remove_file(&path).is_err() {
        return false;
    }
    issued.is_some_and(|issued| issued <= now && now - issued <= LIFETIME_SECONDS)
}

fn read_issued(path: &Path) -> Option<u64> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file()
        || metadata.uid() != nix::unistd::getuid().as_raw()
        || metadata.mode() & 0o077 != 0
        || metadata.len() > MAX_RECEIPT_BYTES
    {
        return None;
    }
    let mut text = String::new();
    file.take(MAX_RECEIPT_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    text.trim().parse().ok()
}

fn private_directory(guard_home: &Path) -> Option<PathBuf> {
    let directory = guard_home.join(DIRECTORY);
    match DirBuilder::new().mode(0o700).create(&directory) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return None,
    }
    existing_directory(guard_home)
}

/// The store, only when it is a real directory the user owns and no one else
/// can read or write.
fn existing_directory(guard_home: &Path) -> Option<PathBuf> {
    let directory = guard_home.join(DIRECTORY);
    let metadata = std::fs::symlink_metadata(&directory).ok()?;
    (metadata.is_dir()
        && metadata.uid() == nix::unistd::getuid().as_raw()
        && metadata.mode() & 0o077 == 0)
        .then_some(directory)
}

/// Remove receipts that can no longer be used, a bounded number per issue.
fn prune(directory: &Path, now: u64) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten().take(MAX_PRUNED_ENTRIES) {
        let path = entry.path();
        if entry.file_name().as_encoded_bytes().starts_with(b".") {
            // A staging name another issue may still be writing: removed
            // only once it is older than any receipt could live.
            let stale = std::fs::symlink_metadata(&path).is_ok_and(|metadata| {
                u64::try_from(metadata.mtime())
                    .is_ok_and(|written| now.saturating_sub(written) > LIFETIME_SECONDS)
            });
            if stale {
                let _ = std::fs::remove_file(&path);
            }
            continue;
        }
        let expired =
            read_issued(&path).is_none_or(|issued| issued > now || now - issued > LIFETIME_SECONDS);
        if expired {
            let _ = std::fs::remove_file(&path);
        }
    }
}

#[cfg(test)]
#[path = "shell_receipt_tests.rs"]
mod tests;
