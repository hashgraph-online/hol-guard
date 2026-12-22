//! Git's data in the writable pytest box.
//!
//! The box grants its workspace whole, but host Git runs the hooks and obeys
//! the settings it finds there. On macOS the box refuses writing them and
//! still lets a test stage or commit. Linux mounts an existing Git folder
//! read-only instead: a mount cannot refuse a name that is not there yet, such
//! as a first hook. A repository that is new after the run is checked by the
//! launcher. The run's private folder is never touched, so a test may make any
//! repository there.

use super::*;
use crate::restricted_pytest::git_folders::{self, Found};
use std::collections::BTreeSet;
use std::path::Component;

/// More than this and the run is refused: each takes its own rule or mount.
const MAX_GIT_PATHS: usize = 256;

fn unchecked(why: &str) -> RestrictedPytestError {
    RestrictedPytestError::new(
        PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE,
        format!(
            "HOL Guard did not run these tests: it could not check the Git folders in the \
             workspace first ({why}). Run them with a smaller --workspace, or with \
             --read-only-workspace."
        ),
    )
}

#[derive(Default)]
struct Scan {
    found: Found,
    /// Every `.git` folder that holds a file, and every `.git` pointer file.
    named: BTreeSet<PathBuf>,
}

fn scan(workspace: &Path) -> Result<Scan, RestrictedPytestError> {
    let mut scan = Scan::default();
    match workspace.symlink_metadata() {
        Ok(_) => {}
        // Nothing is there to protect, and nothing can run there.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(scan),
        Err(_) => return Err(unchecked("the workspace could not be read")),
    }
    // Repeated once when a folder went away meanwhile, since it may have been
    // renamed. What either walk found is protected.
    for _ in 0..2 {
        let stable = workspace_profile::links::visit_files(workspace, |path, relative, link| {
            scan.found.visit(path, relative);
            let mut folder = workspace.to_path_buf();
            for part in Path::new(relative).components() {
                folder.push(part);
                if matches!(part, Component::Normal(name) if name.eq_ignore_ascii_case(".git")) {
                    // A link is followed to its folder, which is found itself.
                    if folder != path || !link {
                        scan.named.insert(folder);
                    }
                    break;
                }
            }
        })
        .map_err(|_| unchecked("it is too large or could not be read"))?;
        if stable {
            break;
        }
    }
    if scan.named.len() + scan.found.git_folders.len() > MAX_GIT_PATHS {
        return Err(unchecked("it holds too many"));
    }
    Ok(scan)
}

/// Seatbelt denials for the workspace: writing what host Git runs or obeys,
/// adding a link to Git's data, and renaming a folder that leads to any of it.
pub(super) fn macos_rules(workspace: &Path) -> Result<Vec<String>, RestrictedPytestError> {
    let Scan { mut found, named } = scan(workspace)?;
    // The rename of a folder above a `.git` names neither.
    found.pointer_holders.extend(
        named
            .iter()
            .filter_map(|git| git.parent())
            .map(Path::to_path_buf),
    );
    let mut patterns = vec![workspace_profile::git_exec_pattern(workspace)?];
    patterns.extend(git_folders::denial_patterns(&[workspace], &found)?);
    let mut rules = vec![format!(
        "(deny file-write* {})",
        filter(&[workspace.to_path_buf()], "literal")
    )];
    rules.extend(
        patterns
            .iter()
            .map(|pattern| format!("(deny file-write* (regex {}))", seatbelt_string(pattern))),
    );
    rules.extend(git_folders::link_denials(
        &[workspace],
        found.git_folders.iter().map(PathBuf::as_path),
    )?);
    Ok(rules)
}

/// What Linux mounts read-only over the writable workspace, outermost first.
pub(super) fn linux_read_only(workspace: &Path) -> Result<Vec<PathBuf>, RestrictedPytestError> {
    let Scan { found, named } = scan(workspace)?;
    let all: BTreeSet<PathBuf> = named.into_iter().chain(found.git_folders).collect();
    if all.iter().any(|path| path.to_str().is_none()) {
        return Err(unchecked("one has a name that is not text"));
    }
    Ok(all.into_iter().collect())
}

#[cfg(test)]
#[path = "pytest_git_data_tests.rs"]
mod tests;
