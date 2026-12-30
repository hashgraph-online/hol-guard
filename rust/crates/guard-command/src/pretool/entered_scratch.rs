//! The temporary folder of the user's that a leading `cd` enters.
//!
//! Agents make a folder below `/tmp` for a reproduction or a set of notes and
//! work in it: `cd /tmp/repro && python3 - <<'PY'`. It holds no repository, so
//! the launch had no root for it and the command kept a review that the same
//! text does not get in a project. A session may already be opened on such a
//! folder, with the sandbox rooted there. This names the folder for a command
//! that enters it, so that the run is held to it in the same way.
//!
//! The root is the folder that is entered and never one above it.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// [`own_folder`] for a `command` that works in `target` only once it is there.
///
/// After `&&` nothing runs unless the `cd` did. After `;` or a new line the
/// next step runs in the session's folder when the `cd` failed, and a script it
/// names by path runs either way, so that text keeps its review. A program
/// typed into the command is all in view, and may follow on the next line.
pub(super) fn entered_scratch(command: &str, target: &Path, home: &str) -> Option<PathBuf> {
    let (_, next) = super::contained_wrapper_plan::leading_cd(command, home)?;
    let typed = || {
        let line = next
            .trim_start_matches([';', ' ', '\t', '\n'])
            .lines()
            .next();
        line.is_some_and(|line| {
            let mut words = line.split_whitespace();
            matches!(words.next(), Some("python" | "python3"))
                && words.next() == Some("-")
                && words.next().is_some_and(|word| word.starts_with("<<"))
        })
    };
    if !next.starts_with("&&") && (next.starts_with("||") || !typed()) {
        return None;
    }
    own_folder(target, home)
}

/// The real path of `target` when it is a folder strictly below a temporary
/// directory that only this user can change, in no repository and not below
/// home. A repository has a root of its own, and its Git data has to stay in
/// view of the box, so a folder inside one is not taken here.
fn own_folder(target: &Path, home: &str) -> Option<PathBuf> {
    let uid = nix::unistd::getuid().as_raw();
    let folder = std::fs::canonicalize(target).ok()?;
    let home = std::fs::canonicalize(home).ok()?;
    if folder.starts_with(&home) || home.starts_with(&folder) {
        return None;
    }
    let base = std::fs::canonicalize("/tmp")
        .ok()
        .into_iter()
        .chain(super::git_routes::private_temporary_base(&folder, uid))
        .find(|base| folder.starts_with(base) && folder != *base)?;
    // Another user who may write to any folder on the way could put a
    // different one in its place between the check and the launch.
    let mine = folder
        .ancestors()
        .take_while(|directory| *directory != base)
        .all(|directory| {
            let hidden = directory
                .file_name()
                .is_none_or(|name| name.as_encoded_bytes().starts_with(b"."));
            !hidden
                && std::fs::symlink_metadata(directory.join(".git")).is_err()
                && std::fs::symlink_metadata(directory).is_ok_and(|metadata| {
                    metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o022 == 0
                })
        });
    (mine && !shared_by_sessions(&folder)).then_some(folder)
}

/// Whether `folder` is the part of an agent's scratch tree above one session,
/// `claude-<uid>` or `claude-<uid>/<project>`. A box rooted there could write
/// to every session's files.
fn shared_by_sessions(folder: &Path) -> bool {
    folder
        .iter()
        .rev()
        .take(2)
        .filter_map(|name| name.to_str()?.strip_prefix("claude-"))
        .any(|uid| !uid.is_empty() && uid.bytes().all(|byte| byte.is_ascii_digit()))
}

#[cfg(test)]
#[path = "entered_scratch_tests.rs"]
mod tests;
