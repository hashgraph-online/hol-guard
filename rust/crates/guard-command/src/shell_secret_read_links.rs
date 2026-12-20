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
#[cfg(unix)]
pub(crate) fn linked_secret_name(
    resolved: &Path,
    cwd: Option<&Path>,
    home_dir: Option<&Path>,
) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::metadata(resolved).ok()?;
    if !metadata.is_file() || metadata.nlink() < 2 {
        return None;
    }
    let mut search = Search {
        file: (metadata.dev(), metadata.ino()),
        cwd,
        home_dir,
        entries: 0,
        started: Instant::now(),
    };
    if let Some(home) = home_dir {
        for name in HOME_FILES {
            if let Some(found) = search.same_file(&home.join(name)) {
                return Some(found);
            }
        }
        for store in HOME_STORES {
            if let Some(found) = search.walk(&home.join(store), MAX_DEPTH - 2) {
                return Some(found);
            }
        }
    }
    cwd.and_then(|root| search.walk(root, 0))
}

#[cfg(not(unix))]
pub(crate) fn linked_secret_name(
    _resolved: &Path,
    _cwd: Option<&Path>,
    _home_dir: Option<&Path>,
) -> Option<String> {
    None
}

#[cfg(unix)]
struct Search<'a> {
    file: (u64, u64),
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
        (metadata.is_file() && (metadata.dev(), metadata.ino()) == self.file).then_some(found.path)
    }

    fn spent(&mut self) -> bool {
        self.entries += 1;
        self.entries > MAX_ENTRIES || self.started.elapsed() > MAX_WALK
    }

    fn walk(&mut self, directory: &Path, depth: usize) -> Option<String> {
        let entries = std::fs::read_dir(directory).ok()?;
        for entry in entries.flatten() {
            if self.spent() {
                return None;
            }
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if kind.is_file() {
                if let Some(found) = self.same_file(&path) {
                    return Some(found);
                }
            } else if kind.is_dir()
                && depth < MAX_DEPTH
                && !SKIPPED.contains(&entry.file_name().to_string_lossy().as_ref())
            {
                if let Some(found) = self.walk(&path, depth + 1) {
                    return Some(found);
                }
            }
        }
        None
    }
}

#[cfg(all(test, unix))]
#[path = "shell_secret_read_links_tests.rs"]
mod tests;
