//! Paths in another project, or in a temporary folder, that a command names
//! and the sandbox may read for that one run.
//!
//! `python3 tool.py /home/me/other/data.csv` reads a file Guard lets a plain
//! `cat` open without asking. The sandbox hides it, so the same read by a
//! script used to wait for a person. Here the run is lent exactly the path the
//! command spells out: read-only, for this run, never remembered.
//!
//! The command chooses these paths, not the person, so the bounds are tighter
//! than for a path a prompt names. A path is lent only when
//!
//! - it passes the prompt-read screens: not hidden, not Guard's home, no
//!   credential name, not broad, and neither inside nor above the workspace;
//! - it is spelled as it really is, so no link moves the loan;
//! - it lies in a repository of this user below the home folder, or is a
//!   temporary folder or file of this user's own. A loose file in the home
//!   folder is in neither and keeps its review;
//! - it is not in another agent session's scratch folder;
//! - a single file has one name and holds no credential.
//!
//! The answer comes from the command's text and the files as they are, because
//! the hook and the launch ask at different times and must agree. The launch
//! asks again, so a path that changed in between is not lent.

use std::path::{Path, PathBuf};

use super::{named_reads, scratch};

/// The most paths one run is lent. Past it nothing is, so the hook never
/// counts on a path the run would then not see.
const MAX_LENT: usize = 8;
/// Longer text is lent nothing.
const MAX_TEXT: usize = 64 * 1024;
const MAX_WORDS: usize = 512;

/// The canonical paths `command` names that its run is lent.
pub(crate) fn lent(
    command: &str,
    workspace: &Path,
    home: Option<&Path>,
    guard_home: Option<&Path>,
) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    if command.len() > MAX_TEXT {
        return found;
    }
    let words = command.split(|c: char| c.is_whitespace() || "\"'`()[]{}<>,;=|&:".contains(c));
    for (count, word) in words.filter(|word| word.starts_with('/')).enumerate() {
        if count == MAX_WORDS {
            return Vec::new();
        }
        let Some(path) = named(word) else {
            continue;
        };
        if found.iter().any(|root| path.starts_with(root)) {
            continue;
        }
        if let Some(path) = lendable(path, workspace, home, guard_home) {
            if !found.contains(&path) {
                found.push(path);
            }
        }
        if found.len() > MAX_LENT {
            return Vec::new();
        }
    }
    found
}

/// The path `word` names: itself, or the folder a file pattern looks in.
fn named(word: &str) -> Option<&Path> {
    let whole = match word.find(['*', '?']) {
        Some(at) => &word[..word[..at].rfind('/')?],
        None => word.trim_end_matches('/'),
    };
    let plain = |c: char| c.is_alphanumeric() || "/_-.+@".contains(c);
    (whole.len() > 1 && whole.chars().all(plain)).then(|| Path::new(whole))
}

fn lendable(
    written: &Path,
    workspace: &Path,
    home: Option<&Path>,
    guard_home: Option<&Path>,
) -> Option<PathBuf> {
    let path = crate::contained_prompt_reads::admissible(written, workspace, home, guard_home)?;
    if path != named_reads::behind_root_alias(written)
        || crate::contained_box_view::another_sessions(&path)
    {
        return None;
    }
    let folder = path.is_dir();
    let own = if scratch::in_temporary(&path) {
        let holder = if folder { &path } else { path.parent()? };
        scratch::own_steps(holder)
            && (!folder || scratch::granted(&path, workspace, home, guard_home))
    } else {
        in_a_repository(&path, home?)
    };
    (own && (folder || named_reads::plain_text_of_one_name(&path))).then_some(path)
}

/// Whether `path` lies in this user's repository somewhere below `home`,
/// outside the macOS folder that holds application data.
fn in_a_repository(path: &Path, home: &Path) -> bool {
    let Ok(real_home) = home.canonicalize() else {
        return false;
    };
    path.starts_with(&real_home)
        && !path.starts_with(real_home.join("Library"))
        && home.to_str().is_some_and(|home| {
            crate::pretool::contained_wrapper::sibling_project_root(path, home).is_some_and(
                |root| {
                    crate::workspace_roots::workspace_admissible(&root, Some(&real_home)).is_some()
                },
            )
        })
}

/// Whether `written`, a full path, names something in `lent` that the run can
/// read: no hidden step, no step up and no credential name on the way.
pub(crate) fn covers(lent: &[PathBuf], written: &str) -> bool {
    let path = named_reads::behind_root_alias(Path::new(written));
    let plain = path
        .components()
        .skip(1)
        .all(|part| matches!(part, std::path::Component::Normal(name) if !name.as_encoded_bytes().starts_with(b".")));
    path.is_absolute()
        && plain
        && lent.iter().any(|root| path.starts_with(root))
        && !crate::secret_path_probe::is_request_secret_path(written, None, None)
        && !guard_secure_fs::credential_named_path(&path)
        && !crate::credential_patterns::withholds(written)
}

#[cfg(test)]
#[path = "workspace_contained_lent_tests.rs"]
mod tests;
