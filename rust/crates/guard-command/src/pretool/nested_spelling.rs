//! A project named from the session folder, spelled in full.
//!
//! [`nested_project`] roots a run at the project a command enters by its full
//! path. Agents also write `cd app && make`, read from the folder the session
//! is open on. That command is the same one as `cd <session folder>/app &&
//! make`, so the hook judges the full spelling and the launch runs it: one more
//! step of the projection both already share, like the one for `cd ~/app`.
//! `git -C app log` names its project the same way ([`git`]),
//! and so does a reader given only full paths ([`reads`]).

use super::nested_project::nested_project;
use std::path::{Component, Path};

#[path = "nested_spelling_commands.rs"]
mod commands;
#[path = "nested_spelling_git.rs"]
mod git;
#[path = "nested_spelling_reads.rs"]
mod reads;

/// `command`, started in `workspace`, with the project it works in spelled in
/// full. `None` when nothing changes, or when the run would keep the session
/// folder anyway.
pub(in crate::pretool) fn in_full(command: &str, workspace: &str, home: &str) -> Option<String> {
    if !cfg!(unix) || !workspace.starts_with('/') || !workspace.chars().all(plain) {
        return None;
    }
    relative_cd(command, workspace)
        .or_else(|| git::in_full(command, workspace, home))
        .or_else(|| reads::in_full(command, workspace, home))
        .filter(|text| nested_project(text, workspace.as_ref(), home).is_some())
}

/// A character no shell reads as anything but itself.
fn plain(character: char) -> bool {
    character.is_ascii_alphanumeric() || "_./@+-".contains(character)
}

/// A folder below `workspace` in plain characters, as an absolute path.
fn below(word: &str, workspace: &str) -> Option<String> {
    let climbs = Path::new(word)
        .components()
        .any(|part| part == Component::ParentDir);
    let named = !word.is_empty() && !word.starts_with(['/', '-']) && word.chars().all(plain);
    (named && !climbs).then(|| {
        let word = word.trim_start_matches("./");
        format!("{}/{word}", workspace.trim_end_matches('/'))
    })
}

/// `cd app …` as `cd <workspace>/app …`.
fn relative_cd(command: &str, workspace: &str) -> Option<String> {
    let blank = [' ', '\t'];
    let rest = command
        .trim_start_matches([' ', '\t', '\n'])
        .strip_prefix("cd")?
        .strip_prefix(blank)?
        .trim_start_matches(blank);
    let end = rest.find(|c| !plain(c)).unwrap_or(rest.len());
    let directory = below(&rest[..end], workspace)?;
    Some(format!("cd {directory}{}", &rest[end..]))
}

#[cfg(test)]
#[cfg(unix)]
#[path = "nested_spelling_tests.rs"]
mod tests;
