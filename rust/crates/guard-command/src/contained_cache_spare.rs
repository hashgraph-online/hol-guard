//! One ready clone of each host package cache, taken once by the next session.
//!
//! Cloning a large cache takes seconds, too long to spend as a run starts, and
//! a command does not always say that it installs. So a background process
//! keeps one clone of each host cache ready in Guard's own home, which no
//! contained run can read or write. A session's run takes it by renaming it
//! into the session's cache directory. A spare is used by one session only and
//! never comes back, so nothing a box writes reaches another session or the
//! host.
//!
//! A spare's name says when it was made, which directory it is and which host
//! cache it came from: `<cache>.ready-<seconds>-<inode>-<source digest>`. It
//! gets that name only once the clone is complete, so a half-made clone, a
//! link or a swapped directory never matches and is never taken. Nothing here
//! runs on the hook path, and a run never waits for a clone to be made.

use std::path::{Path, PathBuf};
use std::time::Duration;

/// The directory in Guard's home that holds the spares.
pub const DIRECTORY: &str = "contained-cache-spares";

/// The runtime command that refills the spares, then `<guard home> <home>`.
pub const COMMAND: &str = "contained-cache-refill";

/// A spare older than this is replaced after the next run.
pub const REFRESH_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

/// A spare older than this is never taken. Package caches are addressed by
/// content, so an older clone only lacks what the host fetched since.
pub const MAX_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// After a refill that could not make a spare for lack of room or a failed
/// clone, the next is tried no sooner than this.
pub const RETRY_AFTER: Duration = Duration::from_secs(10 * 60);

/// A refill stops itself after this long.
pub const REFILL_LIMIT: Duration = Duration::from_secs(120);

/// No spare is made while the volume has less than this free.
pub const FREE_FLOOR_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// Where `guard_home` keeps its spares.
pub fn root(guard_home: &Path) -> PathBuf {
    guard_home.join(DIRECTORY)
}

#[cfg(all(test, target_os = "macos"))]
use macos::{needs, ready, ready_name, refill_seeds};
#[cfg(target_os = "macos")]
pub use macos::{needs_refill, refill};
#[cfg(target_os = "macos")]
pub(crate) use macos::{open_root, take};

/// Spares are copy-on-write clones, which only macOS provides here.
#[cfg(not(target_os = "macos"))]
pub fn needs_refill(_guard_home: &Path, _home: &Path) -> bool {
    false
}

/// Spares are copy-on-write clones, which only macOS provides here.
#[cfg(not(target_os = "macos"))]
pub fn refill(_guard_home: &Path, _home: &Path) {}

#[cfg(target_os = "macos")]
mod macos {
    use std::fs::{self, DirBuilder, File, OpenOptions};
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    use sha2::{Digest, Sha256};

    use super::{root, FREE_FLOOR_BYTES, MAX_AGE, REFRESH_AFTER, RETRY_AFTER};
    use crate::contained_cache_seed::{clone_directory, directory, source, SEEDS};

    /// One spare in the spare directory, read from its name.
    pub(super) struct Spare {
        pub(super) name: String,
        pub(super) age: Duration,
    }

    fn slug(relative: &str) -> String {
        relative.replace('/', "-")
    }

    fn source_digest(host: &Path) -> String {
        Sha256::digest(host.as_os_str().as_encoded_bytes())
            .iter()
            .take(8)
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs())
    }

    pub(super) fn ready_name(relative: &str, made: u64, inode: u64, host: &Path) -> String {
        let digest = source_digest(host);
        format!("{}.ready-{made}-{inode}-{digest}", slug(relative))
    }

    /// The newest complete spare of `relative` cloned from `host`: a real
    /// directory this user owns, the very one its name records.
    pub(super) fn ready(spares: &Path, relative: &str, host: &Path) -> Option<Spare> {
        let prefix = format!("{}.ready-", slug(relative));
        let digest = source_digest(host);
        let uid = nix::unistd::getuid().as_raw();
        let now = now();
        fs::read_dir(spares)
            .ok()?
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                let mut parts = name.strip_prefix(&prefix)?.split('-');
                let made: u64 = parts.next()?.parse().ok()?;
                let inode: u64 = parts.next()?.parse().ok()?;
                if parts.next()? != digest || parts.next().is_some() {
                    return None;
                }
                let metadata = fs::symlink_metadata(entry.path()).ok()?;
                let age = Duration::from_secs(now.checked_sub(made)?);
                (metadata.file_type().is_dir()
                    && metadata.uid() == uid
                    && metadata.ino() == inode
                    && age <= MAX_AGE)
                    .then_some(Spare { name, age })
            })
            .min_by_key(|spare| spare.age)
    }

    /// The spare directory of `guard_home`, opened without following a link.
    pub(crate) fn open_root(guard_home: &Path) -> Option<OwnedFd> {
        directory(None, &root(guard_home))
    }

    /// Move the spare of `relative` to `leaf` below `at`. The rename takes it
    /// from every other run, and never replaces what is already there.
    pub(crate) fn take(
        spares: &OwnedFd,
        guard_home: &Path,
        relative: &str,
        host: &Path,
        at: &OwnedFd,
        leaf: &std::ffi::OsStr,
    ) -> bool {
        ready(&root(guard_home), relative, host).is_some_and(|spare| {
            rustix::fs::renameat_with(
                spares,
                spare.name.as_str(),
                at,
                leaf,
                rustix::fs::RenameFlags::NOREPLACE,
            )
            .is_ok()
        })
    }

    /// A mark that keeps refills of `relative` from starting for a while:
    /// `skip` for a host cache that cannot be cloned, `wait` for an attempt
    /// that may soon succeed.
    fn mark(spares: &Path, relative: &str, kind: &str) -> std::path::PathBuf {
        spares.join(format!("{}.{kind}", slug(relative)))
    }

    fn set_mark(spares: &Path, relative: &str, kind: &str) {
        // Truncating an empty file need not move its time, so it is set.
        if let Ok(file) = File::create(mark(spares, relative, kind)) {
            let _ = file.set_modified(SystemTime::now());
        }
    }

    fn recent(path: &Path, within: Duration) -> bool {
        fs::symlink_metadata(path)
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age < within)
    }

    fn wants(spares: &Path, relative: &str, host: &Path) -> bool {
        fs::symlink_metadata(host).is_ok_and(|metadata| metadata.file_type().is_dir())
            && !recent(&mark(spares, relative, "skip"), REFRESH_AFTER)
            && !recent(&mark(spares, relative, "wait"), RETRY_AFTER)
            && !ready(spares, relative, host).is_some_and(|spare| spare.age < REFRESH_AFTER)
    }

    /// Whether some host cache below `home` has no fresh spare. It reads only
    /// names and a few attributes, so a run can ask as it starts.
    pub fn needs_refill(guard_home: &Path, home: &Path) -> bool {
        needs(guard_home, home, SEEDS)
    }

    pub(super) fn needs(guard_home: &Path, home: &Path, seeds: &[(&str, &str)]) -> bool {
        let spares = root(guard_home);
        seeds
            .iter()
            .any(|(relative, host)| wants(&spares, relative, &home.join(host)))
    }

    /// Make the spares that are missing or old, for the host caches below
    /// `home`. Only one refill works on a cache at a time.
    pub fn refill(guard_home: &Path, home: &Path) {
        refill_seeds(guard_home, home, SEEDS, FREE_FLOOR_BYTES);
    }

    pub(super) fn refill_seeds(guard_home: &Path, home: &Path, seeds: &[(&str, &str)], floor: u64) {
        let spares = root(guard_home);
        // Never `create_all`: an uninstalled Guard home stays gone.
        match DirBuilder::new().mode(0o700).create(&spares) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return,
        }
        let Some(spares_fd) = directory(None, &spares) else {
            return;
        };
        for (relative, host) in seeds {
            let lock = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .mode(0o600)
                .custom_flags(nix::libc::O_NOFOLLOW)
                .open(spares.join(format!("{}.lock", slug(relative))));
            let Ok(lock) = lock else {
                continue;
            };
            // The kernel drops the lock if the holder dies.
            if lock.try_lock().is_err() {
                continue;
            }
            refill_one(&spares, &spares_fd, relative, &home.join(host), home, floor);
        }
    }

    /// Remove every entry of `relative` but `keep`: clones a dead refill left
    /// half made, spares that are old or not what their name says, and the
    /// spare a new one replaces. The caller holds the cache's lock.
    fn prune(spares: &Path, relative: &str, keep: Option<&str>) {
        let building = format!("{}.building-", slug(relative));
        let ready = format!("{}.ready-", slug(relative));
        let Ok(entries) = fs::read_dir(spares) else {
            return;
        };
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if !(name.starts_with(&building) || name.starts_with(&ready))
                || keep == Some(name.as_str())
            {
                continue;
            }
            // Neither call follows a link.
            if fs::remove_file(entry.path()).is_err() {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }

    fn refill_one(
        spares: &Path,
        spares_fd: &OwnedFd,
        relative: &str,
        host: &Path,
        home: &Path,
        floor: u64,
    ) {
        let current = ready(spares, relative, host);
        prune(
            spares,
            relative,
            current.as_ref().map(|spare| spare.name.as_str()),
        );
        if !wants(spares, relative, host) {
            return;
        }
        let room = rustix::fs::statvfs(spares)
            .is_ok_and(|volume| volume.f_bavail.saturating_mul(volume.f_frsize) >= floor);
        if !room {
            set_mark(spares, relative, "wait");
            return;
        }
        let Ok(device) = fs::symlink_metadata(spares).map(|metadata| metadata.dev()) else {
            return;
        };
        if !source(host, device, home) {
            set_mark(spares, relative, "skip");
            return;
        }
        let building = format!("{}.building-{}", slug(relative), std::process::id());
        if !clone_directory(host, spares_fd, &building) {
            set_mark(spares, relative, "wait");
            return;
        }
        let Ok(inode) = fs::symlink_metadata(spares.join(&building)).map(|made| made.ino()) else {
            return;
        };
        let name = ready_name(relative, now(), inode, host);
        if nix::fcntl::renameat(spares_fd, building.as_str(), spares_fd, name.as_str()).is_ok() {
            prune(spares, relative, Some(&name));
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
#[path = "contained_cache_spare_tests.rs"]
mod tests;
