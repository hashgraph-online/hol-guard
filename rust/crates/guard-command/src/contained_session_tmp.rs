//! The temporary directory one session's contained runs share.
//!
//! Each contained run gets a private scratch that goes when the run ends, so
//! a file one call leaves in `$TMPDIR` would be gone by the next call. A
//! session's runs share this directory instead: one per harness session,
//! in a directory of this user's sessions under the system temporary
//! directory, each owned by this user and closed to everyone else. The
//! sandbox takes it as a writable root only when [`checked`] accepts it, and
//! a directory idle for longer than [`MAX_IDLE`] is moved aside the next time
//! any session creates one, and removed in the background.

use std::fs::{self, DirBuilder, File};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};

/// The directory holding this user's session directories is named this,
/// then the user id.
pub const PARENT_PREFIX: &str = "hol-guard-sessions-";
/// Every session directory's name starts with this.
pub const PREFIX: &str = "session-";
/// Hex digits after [`PREFIX`]: half of a SHA-256.
const DIGEST_CHARS: usize = 32;
/// A session directory unused for this long is removed.
pub const MAX_IDLE: Duration = Duration::from_secs(12 * 60 * 60);
/// A cache clone left unplaced this long is removed.
const STAGING_IDLE: Duration = Duration::from_secs(60 * 60);
/// A directory moved aside, for a background process to remove.
const DROPPED_PREFIX: &str = ".dropped-";
/// The longest session id that names a directory.
const MAX_SESSION_BYTES: usize = 256;
/// Session directories looked at when pruning, at most.
const PRUNE_SCAN: usize = 1024;
/// Stale session directories removed per creation, at most.
const PRUNE_LIMIT: usize = 16;

/// Whether a directory moved aside may be waiting to be removed.
static PENDING: AtomicBool = AtomicBool::new(false);

/// Where this user's session directories live, under the canonical system
/// temporary directory.
fn parent() -> Option<PathBuf> {
    let uid = nix::unistd::getuid().as_raw();
    Some(
        std::env::temp_dir()
            .canonicalize()
            .ok()?
            .join(format!("{PARENT_PREFIX}{uid}")),
    )
}

/// A real directory, not a link, this user owns and no one else can open.
fn closed_directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| {
        metadata.file_type().is_dir()
            && metadata.uid() == nix::unistd::getuid().as_raw()
            && metadata.permissions().mode() & 0o777 == 0o700
    })
}

/// [`parent`], created if missing, when it is a closed directory.
fn ensure_parent() -> Option<PathBuf> {
    let parent = parent()?;
    match DirBuilder::new().mode(0o700).create(&parent) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return None,
    }
    closed_directory(&parent).then_some(parent)
}

/// What follows [`PREFIX`] in a session directory's name.
fn is_session_digest(digest: &str) -> bool {
    digest.len() == DIGEST_CHARS
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Where `session` of `harness` keeps its directory.
fn path_for(parent: &Path, harness: &str, session: &str) -> PathBuf {
    let digest = Sha256::digest(format!("{harness}\0{session}").as_bytes());
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    parent.join(format!("{PREFIX}{}", &hex[..DIGEST_CHARS]))
}

/// The session's directory, created if missing and marked used now; `None`
/// when there is no session to name or the directory is not safe to share.
pub fn create(harness: &str, session: &str) -> Option<PathBuf> {
    if harness.is_empty() || session.is_empty() || session.len() > MAX_SESSION_BYTES {
        return None;
    }
    let parent = ensure_parent()?;
    prune(&parent);
    let path = path_for(&parent, harness, session);
    match DirBuilder::new().mode(0o700).create(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return None,
    }
    let path = checked(&path)?;
    // Mark it used, so an active session's directory is never pruned.
    File::open(&path)
        .and_then(|directory| directory.set_modified(SystemTime::now()))
        .ok()?;
    Some(path)
}

/// The session's directory when a run has already made it.
pub fn existing(harness: &str, session: &str) -> Option<PathBuf> {
    if harness.is_empty() || session.is_empty() || session.len() > MAX_SESSION_BYTES {
        return None;
    }
    checked(&path_for(&parent()?, harness, session))
}

/// `path` when it is a session directory this user alone owns: in this
/// user's closed directory of sessions, named for a session, a real
/// directory rather than a link, and closed to group and others.
pub fn checked(path: &Path) -> Option<PathBuf> {
    let parent = parent()?;
    if !closed_directory(&parent) {
        return None;
    }
    let name = path.file_name()?.to_str()?;
    let digest = name.strip_prefix(PREFIX)?;
    if path.parent() != Some(parent.as_path()) || !is_session_digest(digest) {
        return None;
    }
    closed_directory(path).then(|| path.to_path_buf())
}

/// Move an idle session's directory out of the way, for a background process
/// to remove.
fn set_aside(path: &Path, name: &str) -> bool {
    let Ok(now) = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) else {
        return false;
    };
    let aside = format!("{DROPPED_PREFIX}{name}-{}", now.as_nanos());
    let moved = fs::rename(path, path.with_file_name(aside)).is_ok();
    if moved {
        PENDING.store(true, Ordering::Release);
    }
    moved
}

/// Whether `name` is one [`set_aside`] gives: a session directory's name, then
/// when it was moved. Any other directory here is someone else's.
fn is_set_aside(name: &str) -> bool {
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    name.strip_prefix(DROPPED_PREFIX)
        .and_then(|rest| rest.strip_prefix(PREFIX))
        .and_then(|rest| rest.split_once('-'))
        .is_some_and(|(digest, moved)| is_session_digest(digest) && digits(moved))
}

/// Whether directories moved aside may still be there since this was last
/// asked. The caller then starts a process that calls [`remove_dropped`].
pub fn take_pending() -> bool {
    PENDING.swap(false, Ordering::AcqRel)
}

/// Remove every directory moved aside. Nothing uses them any more, so this
/// may run while sessions do.
pub fn remove_dropped() {
    if let Some(parent) = parent().filter(|parent| closed_directory(parent)) {
        remove_dropped_in(&parent);
    }
}

fn remove_dropped_in(parent: &Path) {
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_name().to_str().is_some_and(is_set_aside) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// Remove session directories idle for longer than [`MAX_IDLE`].
fn prune(parent: &Path) {
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    let now = SystemTime::now();
    let mut removed = 0;
    for entry in entries.take(PRUNE_SCAN).flatten() {
        if removed == PRUNE_LIMIT {
            return;
        }
        let path = entry.path();
        // A cache clone a failed seeding left behind; see
        // `contained_cache_seed`. Only this user can write this directory.
        let name = entry.file_name().to_string_lossy().into_owned();
        let dropped = is_set_aside(&name);
        let staging = dropped || name.starts_with(".seed-");
        if dropped {
            PENDING.store(true, Ordering::Release);
        }
        if !staging && checked(&path).is_none() {
            continue;
        }
        // A clone keeps its source's modification time, so a staging
        // directory is aged from its status change, which is its creation.
        let idle = fs::symlink_metadata(&path)
            .ok()
            .and_then(|metadata| {
                if staging {
                    let changed = u64::try_from(metadata.ctime()).ok()?;
                    Some(SystemTime::UNIX_EPOCH + Duration::from_secs(changed))
                } else {
                    metadata.modified().ok()
                }
            })
            .and_then(|modified| now.duration_since(modified).ok());
        let limit = if staging { STAGING_IDLE } else { MAX_IDLE };
        if idle.is_none_or(|idle| idle <= limit) {
            continue;
        }
        // A session's directory can hold whole package caches, so the run
        // that finds it only moves it aside. What is still there long after
        // that lost its remover, and is removed here.
        if (!staging && set_aside(&path, &name)) || fs::remove_dir_all(&path).is_ok() {
            removed += 1;
        }
    }
}

#[cfg(test)]
#[path = "contained_session_tmp_tests.rs"]
mod tests;
