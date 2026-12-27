//! Bounded garbage collection for stale hashed `<guard-home>/native-runtime/<sha256>`
//! directories and aged `runtime-fingerprint-cache` files.
//!
//! Protects the currently executing runtime directory, the newest three hashed
//! directories, and any directory modified within the last 24 hours so active
//! sessions and rolling Core updates are never disrupted.

use std::fs;
use std::path::{Path, PathBuf};

use super::modified_seconds;

const NATIVE_RUNTIME_DIR: &str = "native-runtime";
const FINGERPRINT_CACHE_DIR: &str = "runtime-fingerprint-cache";
const DAEMON_LIFECYCLE_DIR: &str = "daemon-lifecycle";
const MIN_KEEP_RUNTIME_DIRS: usize = 5;
const MIN_RUNTIME_AGE_SECONDS: f64 = 14.0 * 24.0 * 60.0 * 60.0;
const MAX_RUNTIME_DELETES_PER_SWEEP: usize = 32;
const MIN_KEEP_FINGERPRINT_FILES: usize = 16;
const MAX_FINGERPRINT_AGE_SECONDS: f64 = 7.0 * 24.0 * 60.0 * 60.0;
const MIN_KEEP_LIFECYCLE_FILES: usize = 64;
const MAX_LIFECYCLE_AGE_SECONDS: f64 = 7.0 * 24.0 * 60.0 * 60.0;
const MAX_LIFECYCLE_DELETES_PER_SWEEP: usize = 256;

fn is_sha256_dir_name(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn active_runtime_digest(native_root: &Path) -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let rel = exe.strip_prefix(native_root).ok()?;
    let first = rel.components().next()?.as_os_str().to_str()?;
    is_sha256_dir_name(first).then(|| first.to_owned())
}

pub(super) fn prune_stale_runtime_dirs(guard_home: &Path, now: f64) -> usize {
    let native_root = guard_home.join(NATIVE_RUNTIME_DIR);
    if !super::components_unlinked(&native_root) {
        return 0;
    }
    let Ok(meta) = fs::symlink_metadata(&native_root) else {
        return 0;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return 0;
    }
    let active = active_runtime_digest(&native_root);
    let Ok(entries) = fs::read_dir(&native_root) else {
        return 0;
    };
    let mut candidates: Vec<(f64, String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_sha256_dir_name(&name) {
            continue;
        }
        let path = entry.path();
        let Ok(entry_meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if entry_meta.file_type().is_symlink() || !entry_meta.is_dir() {
            continue;
        }
        candidates.push((modified_seconds(&entry_meta), name, path));
    }
    // Newest first; always preserve active digest and the newest MIN_KEEP_RUNTIME_DIRS.
    candidates.sort_by(|left, right| {
        right
            .0
            .total_cmp(&left.0)
            .then_with(|| left.1.cmp(&right.1))
    });
    let mut deleted = 0;
    let mut kept = 0;
    for (mtime, name, path) in candidates {
        if active.as_deref() == Some(name.as_str()) {
            kept += 1;
            continue;
        }
        if kept < MIN_KEEP_RUNTIME_DIRS || (now - mtime) < MIN_RUNTIME_AGE_SECONDS {
            kept += 1;
            continue;
        }
        if deleted >= MAX_RUNTIME_DELETES_PER_SWEEP {
            break;
        }
        if fs::remove_dir_all(&path).is_ok() {
            deleted += 1;
        }
    }
    deleted
}

pub(super) fn prune_stale_fingerprint_cache(guard_home: &Path, now: f64) -> usize {
    let cache_dir = guard_home.join(FINGERPRINT_CACHE_DIR);
    if !super::components_unlinked(&cache_dir) {
        return 0;
    }
    let Ok(meta) = fs::symlink_metadata(&cache_dir) else {
        return 0;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return 0;
    }
    let Ok(entries) = fs::read_dir(&cache_dir) else {
        return 0;
    };
    let mut files: Vec<(f64, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(entry_meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if entry_meta.file_type().is_symlink() || !entry_meta.is_file() {
            continue;
        }
        files.push((modified_seconds(&entry_meta), path));
    }
    files.sort_by(|left, right| right.0.total_cmp(&left.0));
    let mut deleted = 0;
    for (index, (mtime, path)) in files.into_iter().enumerate() {
        if index < MIN_KEEP_FINGERPRINT_FILES || (now - mtime) < MAX_FINGERPRINT_AGE_SECONDS {
            continue;
        }
        if fs::remove_file(&path).is_ok() {
            deleted += 1;
        }
    }
    deleted
}

pub(super) fn prune_stale_daemon_lifecycle(guard_home: &Path, now: f64) -> usize {
    let dir = guard_home.join(DAEMON_LIFECYCLE_DIR);
    if !super::components_unlinked(&dir) {
        return 0;
    }
    let Ok(meta) = fs::symlink_metadata(&dir) else {
        return 0;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return 0;
    }
    let Ok(entries) = fs::read_dir(&dir) else {
        return 0;
    };
    let mut files: Vec<(f64, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(entry_meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if entry_meta.file_type().is_symlink() || !entry_meta.is_file() {
            continue;
        }
        files.push((modified_seconds(&entry_meta), path));
    }
    files.sort_by(|left, right| right.0.total_cmp(&left.0));
    let mut deleted = 0;
    for (index, (mtime, path)) in files.into_iter().enumerate() {
        if deleted >= MAX_LIFECYCLE_DELETES_PER_SWEEP {
            break;
        }
        if index < MIN_KEEP_LIFECYCLE_FILES || (now - mtime) < MAX_LIFECYCLE_AGE_SECONDS {
            continue;
        }
        if fs::remove_file(&path).is_ok() {
            deleted += 1;
        }
    }
    deleted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prunes_only_old_surplus_sha256_runtime_dirs() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Pruning takes no path through a link, and a Mac's temporary folder is one.
        let home = &dir.path().canonicalize().expect("canonical");
        let root = home.join(NATIVE_RUNTIME_DIR);
        fs::create_dir_all(&root).expect("native-runtime");
        let mut newest_mtime = 0.0_f64;
        for index in 0..8 {
            let name = format!("{index:064x}");
            let sub = root.join(name);
            fs::create_dir_all(&sub).expect("sha dir");
            fs::write(sub.join("hol-guard-runtime"), b"synthetic").expect("bin");
            let mtime = modified_seconds(&fs::symlink_metadata(&sub).expect("meta"));
            if mtime > newest_mtime {
                newest_mtime = mtime;
            }
        }
        // Non-hex helper directory must never be removed.
        let direct_lane = root.join("direct-lane");
        fs::create_dir_all(&direct_lane).expect("direct-lane");

        // Within 24h: nothing is pruned even when >3 exist.
        assert_eq!(prune_stale_runtime_dirs(home, newest_mtime + 60.0), 0);

        // Past 24h: keeps newest 3 and prunes the 3 oldest surplus dirs.
        let deleted =
            prune_stale_runtime_dirs(home, newest_mtime + MIN_RUNTIME_AGE_SECONDS + 1_000.0);
        assert_eq!(deleted, 3);
        assert!(direct_lane.is_dir());
        let remaining_hex = fs::read_dir(&root)
            .expect("read_dir")
            .flatten()
            .filter(|e| is_sha256_dir_name(&e.file_name().to_string_lossy()))
            .count();
        assert_eq!(remaining_hex, MIN_KEEP_RUNTIME_DIRS);
    }

    #[test]
    fn prunes_aged_daemon_lifecycle_files_while_keeping_newest_64() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Pruning takes no path through a link, and a Mac's temporary folder is one.
        let home = &dir.path().canonicalize().expect("canonical");
        let root = home.join(DAEMON_LIFECYCLE_DIR);
        fs::create_dir_all(&root).expect("daemon-lifecycle");
        let mut newest_mtime = 0.0_f64;
        for index in 0..70 {
            let file = root.join(format!("000{index:04}-record.json"));
            fs::write(&file, b"{}").expect("record");
            let mtime = modified_seconds(&fs::symlink_metadata(&file).expect("meta"));
            if mtime > newest_mtime {
                newest_mtime = mtime;
            }
        }
        assert_eq!(prune_stale_daemon_lifecycle(home, newest_mtime + 60.0), 0);
        let deleted =
            prune_stale_daemon_lifecycle(home, newest_mtime + MAX_LIFECYCLE_AGE_SECONDS + 1_000.0);
        assert_eq!(deleted, 6);
        let remaining = fs::read_dir(&root).expect("dir").count();
        assert_eq!(remaining, MIN_KEEP_LIFECYCLE_FILES);
    }
}
