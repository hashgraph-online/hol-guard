//! A session's box-owned tool caches, seeded from the host's by copy-on-write.
//!
//! A contained run has no network, so a package manager that starts from an
//! empty cache cannot install a package the host already fetched. With
//! contained entry on, a session's runs keep their tool caches in the
//! session's shared temporary directory, and the session's first run that
//! fetches with a package manager gets a copy-on-write clone of that
//! manager's host content cache there. A run that fetches nothing clones
//! nothing, because the clone takes seconds on a large cache. The clone shares
//! blocks with the host cache until one side writes, so seeding costs no
//! space, and a write in the box never reaches a cache a host tool reads or
//! executes from.
//!
//! Seeding needs APFS clones, so it runs on macOS only; elsewhere the
//! session's caches start empty. A host cache is seeded only when it is a
//! real directory this user owns on the same volume as the session, holds at
//! most [`MAX_ENTRIES`] entries and is not secret-classed. Gradle's home is
//! never seeded, because it keeps `gradle.properties` credentials beside its
//! caches.
//!
//! The clone is made in this user's closed directory of sessions, which no
//! contained run can write, and moved into place relative to directory
//! descriptors opened without following links. A run that swaps a link in
//! for the session's cache directory therefore cannot steer the clone
//! anywhere else.

use std::path::{Path, PathBuf};

/// The cache variables a session's runs use, each below its shared temporary
/// directory `session_tmp`.
pub fn session_caches(session_tmp: &Path) -> Vec<(&'static str, PathBuf)> {
    crate::restricted_pytest::box_caches(session_tmp).into()
}

/// The directory below `session_tmp` that holds the session's caches.
pub const CACHE_DIRECTORY: &str = "cache";

/// A host cache with more entries than this is not seeded: cloning it would
/// hold the run's start for too long.
pub const MAX_ENTRIES: usize = 100_000;

/// Each seeded cache, as `(path below the session's cache directory, host
/// cache below HOME)`. The first half matches [`session_caches`].
pub const SEEDS: &[(&str, &str)] = &[
    ("npm/_cacache", ".npm/_cacache"),
    ("yarn", "Library/Caches/Yarn"),
    ("pnpm-store", "Library/pnpm/store"),
    ("bun", ".bun/install/cache"),
    ("pip", "Library/Caches/pip"),
    ("uv", ".cache/uv"),
    ("deno", "Library/Caches/deno"),
];

/// The seeds a run of `argv` may fetch from: those of each package manager a
/// command in it calls with a word that fetches. A script that fetches without
/// the command saying so starts from an empty cache.
pub fn wanted(argv: &[String]) -> Vec<(&'static str, &'static str)> {
    let text = argv.join(" ");
    let managers: Vec<&str> = text
        .split([';', '&', '|', '(', ')', '\n', '`'])
        .flat_map(fetching_managers)
        .collect();
    SEEDS
        .iter()
        .filter(|(relative, _)| managers.iter().any(|name| relative.starts_with(name)))
        .copied()
        .collect()
}

/// The managers one simple command fetches with, each named as its seed is.
fn fetching_managers(command: &str) -> Vec<&'static str> {
    let words: Vec<&str> = command
        .split([' ', '\t', '\'', '"'])
        .filter(|word| !word.is_empty())
        .collect();
    words
        .iter()
        .enumerate()
        .filter_map(|(index, word)| {
            let name = word.rsplit('/').next().unwrap_or(word);
            let next: Vec<&str> = words[index + 1..]
                .iter()
                .filter(|word| !word.starts_with('-'))
                .take(3)
                .copied()
                .collect();
            let calls = |verbs: &[&str]| next.iter().any(|word| verbs.contains(word));
            match name {
                "npx" => Some("npm"),
                "npm" => calls(&[
                    "install", "i", "ci", "add", "update", "up", "rebuild", "create", "init",
                ])
                .then_some("npm"),
                // A bare `yarn` installs.
                "yarn" => (next.is_empty()
                    || calls(&["install", "add", "up", "upgrade", "dlx", "create"]))
                .then_some("yarn"),
                "pnpm" => calls(&[
                    "install", "i", "add", "update", "up", "fetch", "rebuild", "dlx", "create",
                ])
                .then_some("pnpm"),
                "bunx" => Some("bun"),
                "bun" => calls(&["install", "i", "add", "update", "x", "create"]).then_some("bun"),
                "uvx" => Some("uv"),
                "uv" => {
                    calls(&["sync", "add", "run", "pip", "tool", "lock", "venv"]).then_some("uv")
                }
                "deno" => Some("deno"),
                _ if name == "pip" || name.starts_with("pip3") => {
                    calls(&["install", "download", "wheel"]).then_some("pip")
                }
                _ => None,
            }
        })
        .collect()
}

/// Seed the caches a run of `argv` may fetch from, in the session whose shared
/// temporary directory is `session_tmp`, from the host caches below `home`,
/// and name the ones seeded now. A cache the session already has is left
/// alone, so only the first such run pays for the clone. Any failure leaves
/// that cache empty.
#[cfg(target_os = "macos")]
pub fn seed(session_tmp: &Path, home: &Path, argv: &[String]) -> Vec<&'static str> {
    seed_from(session_tmp, home, &wanted(argv))
}

/// Seeding needs copy-on-write clones, which only macOS provides here.
#[cfg(not(target_os = "macos"))]
pub fn seed(_session_tmp: &Path, _home: &Path, _argv: &[String]) -> Vec<&'static str> {
    Vec::new()
}

#[cfg(target_os = "macos")]
fn seed_from(session_tmp: &Path, home: &Path, seeds: &[(&'static str, &str)]) -> Vec<&'static str> {
    use std::os::unix::fs::MetadataExt;
    let Some(session) = crate::contained_session_tmp::checked(session_tmp) else {
        return Vec::new();
    };
    let (Some(parent), Some(name)) = (session.parent(), session.file_name()) else {
        return Vec::new();
    };
    let Ok(device) = std::fs::symlink_metadata(parent).map(|metadata| metadata.dev()) else {
        return Vec::new();
    };
    let Some(parent_fd) = directory(None, parent) else {
        return Vec::new();
    };
    let Some(cache_fd) = directory(Some(&parent_fd), Path::new(name))
        .and_then(|session_fd| subdirectory(&session_fd, CACHE_DIRECTORY))
    else {
        return Vec::new();
    };
    seeds
        .iter()
        .filter(|(relative, host)| {
            // A cache the session already has is skipped before the host
            // cache is walked, so later runs never pay for that walk.
            let host = home.join(host);
            !present(&cache_fd, Path::new(relative))
                && source(&host, device, home)
                && place(&parent_fd, &cache_fd, Path::new(relative), &host)
        })
        .map(|(relative, _)| *relative)
        .collect()
}

/// Whether the session's cache already holds `relative`, judged without
/// following a link or creating anything. [`place`] checks again under its
/// own descriptors, so this only saves the walk.
#[cfg(target_os = "macos")]
fn present(cache_fd: &std::os::fd::OwnedFd, relative: &Path) -> bool {
    let Some(leaf) = relative.file_name() else {
        return false;
    };
    let mut at = None;
    if let Some(middle) = relative.parent() {
        for part in middle.iter() {
            let from = at.as_ref().unwrap_or(cache_fd);
            let Some(next) = directory(Some(from), Path::new(part)) else {
                return false;
            };
            at = Some(next);
        }
    }
    let at = at.as_ref().unwrap_or(cache_fd);
    nix::sys::stat::fstatat(at, leaf, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW).is_ok()
}

/// A directory opened without following a link, relative to `at` when given.
#[cfg(target_os = "macos")]
fn directory(at: Option<&std::os::fd::OwnedFd>, path: &Path) -> Option<std::os::fd::OwnedFd> {
    use nix::fcntl::OFlag;
    use nix::sys::stat::Mode;
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let fd = match at {
        Some(at) => nix::fcntl::openat(at, path, flags, Mode::empty()),
        None => nix::fcntl::open(path, flags, Mode::empty()),
    }
    .ok()?;
    let owner = nix::sys::stat::fstat(&fd).ok()?.st_uid;
    (owner == nix::unistd::getuid().as_raw()).then_some(fd)
}

/// The directory `name` below `at`, created closed if missing.
#[cfg(target_os = "macos")]
fn subdirectory(at: &std::os::fd::OwnedFd, name: &str) -> Option<std::os::fd::OwnedFd> {
    use nix::sys::stat::Mode;
    match nix::sys::stat::mkdirat(at, name, Mode::S_IRWXU) {
        Ok(()) | Err(nix::errno::Errno::EEXIST) => {}
        Err(_) => return None,
    }
    directory(Some(at), Path::new(name))
}

/// Whether `host` may seed a session: a real directory this user owns on
/// the session's volume `device`, not secret-classed, and small enough.
#[cfg(target_os = "macos")]
fn source(host: &Path, device: u64, home: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(metadata) = std::fs::symlink_metadata(host) else {
        return false;
    };
    metadata.file_type().is_dir()
        && metadata.uid() == nix::unistd::getuid().as_raw()
        && metadata.dev() == device
        && host.to_str().is_some_and(|text| {
            !crate::secret_path_probe::is_request_secret_path(text, None, Some(home))
        })
        && !guard_secure_fs::credential_named_path(host)
        && within_entries(host, MAX_ENTRIES)
}

/// Whether the tree below `root` holds at most `limit` entries. Links are
/// counted, never followed.
#[cfg(target_os = "macos")]
fn within_entries(root: &Path, limit: usize) -> bool {
    let mut pending = vec![root.to_path_buf()];
    let mut seen = 0usize;
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            return false;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                return false;
            };
            seen += 1;
            if seen > limit {
                return false;
            }
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                pending.push(entry.path());
            }
        }
    }
    true
}

/// Clone `host` into the closed directory `parent`, then move the clone to
/// `relative` below the session's cache. Nothing happens when the session
/// already has that cache.
#[cfg(target_os = "macos")]
fn place(
    parent_fd: &std::os::fd::OwnedFd,
    cache_fd: &std::os::fd::OwnedFd,
    relative: &Path,
    host: &Path,
) -> bool {
    let Some(leaf) = relative.file_name() else {
        return false;
    };
    // Every directory between the cache and the seeded one, opened in turn.
    let mut at = None;
    if let Some(middle) = relative.parent() {
        for part in middle.iter().filter_map(|part| part.to_str()) {
            let from = at.as_ref().unwrap_or(cache_fd);
            let Some(next) = subdirectory(from, part) else {
                return false;
            };
            at = Some(next);
        }
    }
    let at = at.as_ref().unwrap_or(cache_fd);
    if nix::sys::stat::fstatat(at, leaf, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW).is_ok() {
        return false;
    }
    let mut suffix = [0u8; 8];
    if getrandom::fill(&mut suffix).is_err() {
        return false;
    }
    let staging_name = format!(
        ".seed-{}",
        suffix
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    // One `clonefile` of the whole directory, many times faster than a clone
    // per file. Links are cloned as links. A filesystem without clones fails
    // here rather than copying the cache byte by byte.
    let Some(source) = directory(None, host) else {
        return false;
    };
    let cloned = rustix::fs::fclonefileat(
        &source,
        parent_fd,
        staging_name.as_str(),
        rustix::fs::CloneFlags::NOFOLLOW,
    )
    .is_ok();
    // A run killed in between leaves the clone under its staging name, which
    // the session prune removes.
    cloned && nix::fcntl::renameat(parent_fd, staging_name.as_str(), at, leaf).is_ok()
}

#[cfg(test)]
#[path = "contained_cache_seed_tests.rs"]
mod tests;
