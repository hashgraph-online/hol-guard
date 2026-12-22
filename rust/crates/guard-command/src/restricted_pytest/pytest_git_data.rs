//! Git's data in the writable pytest box.
//!
//! The box grants its workspace whole, but host Git runs the hooks and obeys
//! the settings it finds there. On macOS the box refuses writing them and
//! still lets a test stage or commit. Linux mounts an existing Git folder
//! read-only instead: a mount cannot refuse a name that is not there yet, such
//! as a first hook. A repository that is new after the run is checked by the
//! launcher. The run's private folder is never touched, so a test may make any
//! repository there.
//!
//! A workspace too large to search, or with too many repositories to list, gets
//! broader rules that need no list, never a refused run.

use super::*;
use crate::restricted_pytest::git_folders::{self, Found};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

/// More repositories than this and macOS gets the rules that list none: the
/// system refuses a profile that is too large.
const MAX_LISTED: usize = 256;
const MAX_LISTED_BYTES: usize = 256 * 1024;
const MAX_UNREADABLE: usize = 16;
/// Each takes three of the 9000 arguments bubblewrap accepts.
const MAX_MOUNTS: usize = 2_048;
/// The launch request has nine seconds for all its work.
const LIMITS: (usize, Duration) = (600_000, Duration::from_secs(4));
/// Large folders that seldom hold a repository of their own, searched last.
const SEARCHED_LAST: &[&str] = &["node_modules", "target", ".venv", "venv"];

#[derive(Default)]
struct Scan {
    found: Found,
    /// Every `.git` folder that holds something, and every `.git` pointer file.
    named: BTreeSet<PathBuf>,
    /// Folders not searched to the end, with all that is below them.
    missed: BTreeSet<PathBuf>,
    /// The search ran out of entries or time.
    cut: bool,
    /// A folder went away while it was searched, perhaps to another name.
    moved: bool,
}

impl Scan {
    fn search(&mut self, workspace: &Path, (entries, time): (usize, Duration)) {
        let deadline = Instant::now() + time;
        let mut left = entries;
        // The workspace's own repository, however much is beside it.
        self.git(&workspace.join(".git"));
        let mut pending = vec![workspace.to_path_buf()];
        let mut last = Vec::new();
        while let Some(directory) = pending.pop().or_else(|| last.pop()) {
            let listing = match std::fs::read_dir(&directory) {
                Ok(listing) => listing,
                Err(error) => {
                    self.lost(&error, &directory);
                    continue;
                }
            };
            for entry in listing {
                left = left.saturating_sub(1);
                if left == 0 || Instant::now() > deadline {
                    self.cut = true;
                    self.missed.insert(directory);
                    self.missed.extend(pending);
                    self.missed.extend(last);
                    return;
                }
                let (path, kind) =
                    match entry.and_then(|entry| Ok((entry.path(), entry.file_type()?))) {
                        Ok(entry) => entry,
                        Err(error) => {
                            self.lost(&error, &directory);
                            continue;
                        }
                    };
                let name = path.file_name().unwrap_or_default();
                if !kind.is_dir() {
                    if let Some(relative) = path.strip_prefix(workspace).ok().and_then(Path::to_str)
                    {
                        self.found.visit(&path, relative);
                    } else if name.eq_ignore_ascii_case("HEAD") {
                        // Below a name that is not text.
                        self.missed.insert(directory.clone());
                    }
                }
                if name.eq_ignore_ascii_case(".git") {
                    // A link is followed to its folder, which is found itself.
                    if !kind.is_symlink() {
                        self.git(&path);
                    }
                } else if kind.is_dir() {
                    if SEARCHED_LAST.iter().any(|late| name == *late) {
                        last.push(path);
                    } else {
                        pending.push(path);
                    }
                }
            }
        }
    }

    /// All below a `.git` is protected with it, so it is not searched.
    fn git(&mut self, path: &Path) {
        let Ok(metadata) = path.symlink_metadata() else {
            return;
        };
        let empty = metadata.is_dir()
            && std::fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_none());
        if !metadata.is_symlink() && !empty {
            self.named.insert(path.to_path_buf());
        }
    }

    fn lost(&mut self, error: &std::io::Error, directory: &Path) {
        if matches!(
            error.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
        ) {
            self.moved = true;
        } else {
            self.missed.insert(directory.to_path_buf());
        }
    }
}

fn scan(workspace: &Path, limits: (usize, Duration)) -> Scan {
    let mut scan = Scan::default();
    // Nothing is there to protect, and nothing can run there.
    if matches!(workspace.symlink_metadata(), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    {
        return scan;
    }
    scan.search(workspace, limits);
    // Repeated once when a folder went away meanwhile, since it may have been
    // renamed. What either walk found is protected.
    if scan.moved && scan.missed.is_empty() {
        scan.search(workspace, limits);
    }
    scan
}

/// Seatbelt denials for the workspace: writing what host Git runs or obeys,
/// adding a link to Git's data, and renaming a folder that leads to any of it.
pub(super) fn macos_rules(workspace: &Path) -> Result<Vec<String>, RestrictedPytestError> {
    macos_rules_within(workspace, LIMITS)
}

fn macos_rules_within(
    workspace: &Path,
    limits: (usize, Duration),
) -> Result<Vec<String>, RestrictedPytestError> {
    let Scan {
        mut found,
        named,
        missed,
        cut,
        ..
    } = scan(workspace, limits);
    // The rename of a folder above a `.git` names neither.
    found.pointer_holders.extend(
        named
            .iter()
            .filter_map(|git| git.parent())
            .map(Path::to_path_buf),
    );
    let mut rules = vec![format!(
        "(deny file-write* {})",
        filter(&[workspace.to_path_buf()], "literal")
    )];
    rules.push(write_denial(&workspace_profile::git_exec_pattern(
        workspace,
    )?));
    // A folder that could not be read gets the rules that need no list, and
    // keeps its place.
    found.pointer_holders.extend(missed.iter().cloned());
    let few = !cut
        && missed.len() <= MAX_UNREADABLE
        && found.git_folders.len() + found.pointer_holders.len() <= MAX_LISTED;
    let own = few.then(|| {
        let mut rules = listed(workspace, &found)?;
        for folder in &missed {
            rules.extend(unlisted(folder)?);
        }
        Ok::<_, RestrictedPytestError>(rules)
    });
    match own.and_then(Result::ok) {
        Some(own) if own.iter().map(String::len).sum::<usize>() <= MAX_LISTED_BYTES => {
            rules.extend(own);
        }
        _ => rules.extend(unlisted(workspace)?),
    }
    Ok(rules)
}

fn write_denial(pattern: &str) -> String {
    format!("(deny file-write* (regex {}))", seatbelt_string(pattern))
}

/// The rules for each repository the search found.
fn listed(workspace: &Path, found: &Found) -> Result<Vec<String>, RestrictedPytestError> {
    let mut rules: Vec<String> = git_folders::denial_patterns(&[workspace], found)?
        .iter()
        .map(|pattern| write_denial(pattern))
        .collect();
    rules.extend(git_folders::link_denials(
        &[workspace],
        found.git_folders.iter().map(PathBuf::as_path),
    )?);
    Ok(rules)
}

/// The rules that hold for a repository nobody listed. They refuse more than
/// Git needs: writing anything named like a Git hook folder or setting, such as
/// `hooks/` or `config`, anywhere below `folder`, and renaming or removing any
/// folder there. pytest may still rename the folder it makes its cache in.
fn unlisted(folder: &Path) -> Result<Vec<String>, RestrictedPytestError> {
    let root = workspace_profile::ci(&folder.to_string_lossy())?;
    let mut rules: Vec<String> = workspace_profile::bounded(
        &format!("^{root}/(.*/)?"),
        &git_folders::entries()?,
        "(/.*)?$",
    )?
    .iter()
    .map(|pattern| write_denial(pattern))
    .collect();
    rules.push(format!(
        "(deny file-write-unlink (require-all (vnode-type DIRECTORY) (regex {}) \
         (require-not (regex {}))))",
        seatbelt_string(&format!("^{root}/")),
        seatbelt_string(&format!("^{root}/(.*/)?pytest-cache-files-[^/]*$")),
    ));
    rules.extend(git_folders::link_denials(&[folder], [])?);
    Ok(rules)
}

/// What Linux mounts read-only over the writable workspace, outermost first: a
/// folder that was not searched to the end is mounted whole.
pub(super) fn linux_read_only(workspace: &Path) -> Result<Vec<PathBuf>, RestrictedPytestError> {
    linux_read_only_within(workspace, LIMITS, MAX_MOUNTS)
}

fn linux_read_only_within(
    workspace: &Path,
    limits: (usize, Duration),
    mounts: usize,
) -> Result<Vec<PathBuf>, RestrictedPytestError> {
    let Scan {
        found,
        named,
        missed,
        ..
    } = scan(workspace, limits);
    let mut all: BTreeSet<PathBuf> = named.into_iter().chain(found.git_folders).collect();
    // A name an argument cannot hold is protected with the folder above it.
    all = all
        .iter()
        .chain(&missed)
        .filter_map(|path| path.ancestors().find(|path| path.to_str().is_some()))
        .map(Path::to_path_buf)
        .collect();
    // Too many: the deepest are protected with the folder above them.
    while all.len() > mounts {
        let deepest = all.iter().map(|path| path.components().count()).max();
        all = all
            .into_iter()
            .map(|path| match path.parent() {
                Some(parent) if Some(path.components().count()) == deepest && path != workspace => {
                    parent.to_path_buf()
                }
                _ => path,
            })
            .collect();
    }
    // Inside a mount that is already read-only another one adds nothing.
    let mut kept: Vec<PathBuf> = Vec::new();
    for path in all {
        if !kept.last().is_some_and(|above| path.starts_with(above)) {
            kept.push(path);
        }
    }
    Ok(kept)
}

#[cfg(test)]
#[path = "pytest_git_data_tests.rs"]
mod tests;
