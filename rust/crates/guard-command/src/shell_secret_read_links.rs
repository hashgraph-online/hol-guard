//! A shell read of a file that is another name of a credential.
//!
//! A hard link gives a file a second name, and a name says nothing about the
//! file behind it: `notes/linked.txt` can be the same file as `.env`. The
//! read review matches names, so without this check `cat notes/linked.txt`
//! printed the credential and only the redaction after the command ran
//! stood in the way.
//!
//! A file with one link has no other name, so the check costs one `stat` for
//! nearly every read. For a file with more than one link, the workspace and
//! the credential stores in the home folder are searched for a name the read
//! review would stop with the same device and inode. The search is bounded;
//! package trees and `.git` are skipped, since package managers and Git link
//! files there on purpose and a search through them would run out of budget
//! on every read of a linked package file.

use std::path::Path;
use std::time::{Duration, Instant};

use crate::shell_secret_read_support::classify_secret_path;

/// The most directory entries one check reads.
const MAX_ENTRIES: usize = 20_000;
/// The longest one check may take.
const MAX_WALK: Duration = Duration::from_millis(150);
/// How deep under the workspace the search goes.
const MAX_DEPTH: usize = 8;
/// Directories the workspace search does not enter.
const SKIPPED: [&str; 6] = [
    "node_modules",
    ".git",
    "target",
    ".venv",
    "venv",
    "__pycache__",
];
/// Credential folders under the home folder, searched two levels deep.
const HOME_STORES: [&str; 7] = [
    ".ssh",
    ".aws",
    ".config/gh",
    ".docker",
    ".kube",
    ".gnupg",
    ".azure",
];
/// Credential files directly in the home folder.
const HOME_FILES: [&str; 6] = [
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".env",
    ".pgpass",
];

/// The credential `resolved` is another name of, when the search finds one.
/// Exhaustion is not proof that no protected name exists.
#[cfg(unix)]
pub(crate) fn linked_secret_name(
    resolved: &Path,
    cwd: Option<&Path>,
    home_dir: Option<&Path>,
) -> Result<Option<String>, Spent> {
    use std::os::unix::fs::MetadataExt;
    let Ok(metadata) = std::fs::metadata(resolved) else {
        return Ok(None);
    };
    if !metadata.is_file() || metadata.nlink() < 2 {
        return Ok(None);
    }
    let files = std::collections::HashSet::from([(metadata.dev(), metadata.ino())]);
    search(&files, cwd, home_dir)
}

/// Whether any of `files`, given by device and inode, is another name of a
/// credential. A search that runs out of budget answers `true`: only a
/// finished search proves none is.
#[cfg(unix)]
pub(crate) fn any_linked_secret(
    files: &std::collections::HashSet<(u64, u64)>,
    cwd: Option<&Path>,
    home_dir: Option<&Path>,
) -> bool {
    !files.is_empty() && !matches!(search(files, cwd, home_dir), Ok(None))
}

#[cfg(unix)]
fn search(
    files: &std::collections::HashSet<(u64, u64)>,
    cwd: Option<&Path>,
    home_dir: Option<&Path>,
) -> Result<Option<String>, Spent> {
    let mut search = Search {
        files,
        cwd,
        home_dir,
        entries: 0,
        started: Instant::now(),
    };
    let mut roots = Vec::new();
    if let Some(home) = home_dir {
        for name in HOME_FILES {
            if let Some(found) = search.same_file(&home.join(name)) {
                return Ok(Some(found));
            }
        }
        roots.extend(
            HOME_STORES
                .iter()
                .map(|store| (home.join(store), MAX_DEPTH - 2)),
        );
    }
    roots.extend(cwd.map(|root| (root.to_path_buf(), 0)));
    search.walk(roots)
}

/// The search ran out of budget before it finished.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Spent;

#[cfg(not(unix))]
pub(crate) fn linked_secret_name(
    _resolved: &Path,
    _cwd: Option<&Path>,
    _home_dir: Option<&Path>,
) -> Result<Option<String>, Spent> {
    Ok(None)
}

#[cfg(unix)]
struct Search<'a> {
    files: &'a std::collections::HashSet<(u64, u64)>,
    cwd: Option<&'a Path>,
    home_dir: Option<&'a Path>,
    entries: usize,
    started: Instant,
}

#[cfg(unix)]
impl Search<'_> {
    /// The credential `path` names, when it is the file being read.
    fn same_file(&self, path: &Path) -> Option<String> {
        use std::os::unix::fs::MetadataExt;
        let found = classify_secret_path(&path.to_string_lossy(), self.cwd, self.home_dir)?;
        let metadata = std::fs::symlink_metadata(path).ok()?;
        (metadata.is_file() && self.files.contains(&(metadata.dev(), metadata.ino())))
            .then_some(found.path)
    }

    fn spent(&mut self) -> bool {
        self.entries += 1;
        self.entries > MAX_ENTRIES || self.started.elapsed() > MAX_WALK
    }

    /// Search breadth first, so the names near each root, where credentials
    /// live, are checked before the budget can run out in a deep tree.
    fn walk(&mut self, roots: Vec<(std::path::PathBuf, usize)>) -> Result<Option<String>, Spent> {
        let mut pending: std::collections::VecDeque<_> = roots.into();
        while let Some((directory, depth)) = pending.pop_front() {
            let Ok(entries) = std::fs::read_dir(&directory) else {
                continue;
            };
            for entry in entries.flatten() {
                if self.spent() {
                    return Err(Spent);
                }
                let Ok(kind) = entry.file_type() else {
                    continue;
                };
                let path = entry.path();
                if kind.is_file() {
                    if let Some(found) = self.same_file(&path) {
                        return Ok(Some(found));
                    }
                } else if kind.is_dir()
                    && depth < MAX_DEPTH
                    && !SKIPPED.contains(&entry.file_name().to_string_lossy().as_ref())
                {
                    pending.push_back((path, depth + 1));
                }
            }
        }
        Ok(None)
    }
}

#[cfg(all(test, unix))]
#[path = "shell_secret_read_links_tests.rs"]
mod tests;
