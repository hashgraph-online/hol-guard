//! A write that reaches Guard's own state, programs or controls is a block.
//!
//! The name screen in [`super::reaches_guard`] sends a command that merely
//! mentions Guard to a review, and a review can end in an Allow. A command that
//! writes, moves or removes a file inside Guard's state directory, an
//! installed Guard program or the desktop application has no choice worth
//! offering: an agent that edits the store the approval decision lives in
//! could settle its own request. So such a write is refused outright, with no
//! review card, whatever the mode, and before contained entry is consulted.
//!
//! Only the destination is judged by where it points. A copy out of Guard's
//! state, a search over it, and a message that names Guard stay as they were.
//! Git, `sqlite3` and the interpreters keep their existing review: Git paths
//! are judged by [`super::guard_names`] already, and a program body is the
//! script content screen's.

use super::guard_names::{moved_by, names_guard_literal, names_guard_state, Moved};
use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::path::{Component, Path, PathBuf};

pub(super) const REASON_CODE: &str = "native_guard_state_write";
pub(super) const REASON: &str = "HOL Guard blocked a command that writes Guard's own state, programs or controls. Change Guard's settings in HOL Guard Desktop or the approval center yourself.";

/// Programs that write every path operand they are given.
const WRITES_EVERY_OPERAND: &[&str] = &[
    "rm", "rmdir", "unlink", "shred", "truncate", "touch", "tee", "mv", "chmod", "chown", "chgrp",
    "mkdir",
];
/// Programs that write only the destination operand.
const WRITES_DESTINATION: &[&str] = &["cp", "install", "ln", "rsync"];

/// Where a command runs and which Guard home it decides for.
#[derive(Clone, Copy)]
pub(super) struct Place<'a> {
    pub(super) guard_home: Option<&'a str>,
    pub(super) home_dir: Option<&'a str>,
    pub(super) cwd: Option<&'a str>,
}

/// Whether any segment writes a path that reaches Guard's state, an installed
/// Guard program or the desktop application.
pub(super) fn writes_guard_surface(model: &CanonicalCommandV1, place: Place<'_>) -> bool {
    model.segments.iter().enumerate().any(|(index, segment)| {
        let moved = moved_by(&model.segments[..index]);
        written_paths(segment)
            .iter()
            .any(|path| reaches_guard(path, &moved, place))
    })
}

/// Every path the segment writes: operands of a writing program and the
/// targets of its redirections.
fn written_paths(segment: &CommandSegmentV1) -> Vec<String> {
    let mut paths = redirect_targets(segment);
    let program = crate::command_compatibility::basename(segment);
    let program = program.as_str();
    let words = operands(segment);
    if WRITES_EVERY_OPERAND.contains(&program) {
        paths.extend(words);
    } else if WRITES_DESTINATION.contains(&program) {
        paths.extend(destination(segment, words));
    } else if program == "sed" && edits_in_place(segment) {
        let has_script_option = segment
            .arguments
            .iter()
            .any(|argument| argument == "-e" || argument.starts_with("--expression"));
        paths.extend(words.into_iter().skip(usize::from(!has_script_option)));
    } else if program == "dd" {
        paths.extend(
            segment
                .arguments
                .iter()
                .filter_map(|argument| argument.strip_prefix("of="))
                .map(str::to_owned),
        );
    }
    paths
}

fn edits_in_place(segment: &CommandSegmentV1) -> bool {
    segment.arguments.iter().any(|argument| {
        argument == "--in-place"
            || argument.starts_with("--in-place=")
            || (argument.starts_with("-i") && !argument.starts_with("--"))
    })
}

/// The destination of a copy, link, install or sync: the `-t` directory, or
/// the last operand.
fn destination(segment: &CommandSegmentV1, operands: Vec<String>) -> Option<String> {
    let mut arguments = segment.arguments.iter();
    while let Some(argument) = arguments.next() {
        if argument == "-t" || argument == "--target-directory" {
            return arguments.next().cloned();
        }
        if let Some(directory) = argument.strip_prefix("--target-directory=") {
            return Some(directory.to_owned());
        }
    }
    operands.into_iter().next_back()
}

/// The path operands: arguments that are not options, redirections or the
/// word after a bare redirection operator.
fn operands(segment: &CommandSegmentV1) -> Vec<String> {
    let mut found = Vec::new();
    let mut skip_next = false;
    for argument in &segment.arguments {
        if std::mem::take(&mut skip_next) {
            continue;
        }
        if argument.contains('>') || argument.contains('<') {
            skip_next = argument.ends_with(['>', '<', '|']);
            continue;
        }
        if argument.starts_with('-') && argument != "-" {
            continue;
        }
        found.push(argument.clone());
    }
    found
}

/// The files the segment's redirections write. `/dev/null` and descriptor
/// duplication (`2>&1`) write nothing a user could lose.
fn redirect_targets(segment: &CommandSegmentV1) -> Vec<String> {
    let mut targets = Vec::new();
    let mut tokens = segment.tokens.iter();
    while let Some(token) = tokens.next() {
        let Some(at) = token.find('>') else {
            continue;
        };
        if !token[..at].chars().all(|c| c.is_ascii_digit() || c == '&') {
            continue;
        }
        let rest = token[at..].trim_start_matches(['>', '|']);
        let target = if rest.is_empty() {
            tokens.next().cloned()
        } else {
            Some(rest.to_owned())
        };
        if let Some(target) = target.filter(|t| !t.starts_with('&') && t != "/dev/null") {
            targets.push(target);
        }
    }
    targets
}

/// Whether a written path points into Guard's surface, as written, after an
/// earlier `cd`, or as resolved from the working directory.
fn reaches_guard(path: &str, moved: &Moved, place: Place<'_>) -> bool {
    if names_guard_state(path) {
        return true;
    }
    if path.contains('$') || path.contains('`') {
        return false;
    }
    // A relative path in a checkout is the user's work even when a file in it
    // is named like a Guard program (`scripts/hol-guard`); it counts only
    // through Guard's state folder, or once an earlier `cd` has moved the shell.
    let relative = !path.starts_with(['/', '~', '\\']) && path.as_bytes().get(1) != Some(&b':');
    let moved_away = !moved.bases.is_empty() || moved.unknown;
    if (!relative || moved_away) && names_guard_literal(path, moved) {
        return true;
    }
    let Some(target) = absolute(path, place) else {
        return false;
    };
    let named = normalized(&target);
    let lexical = named.to_string_lossy().into_owned();
    if names_guard_state(&lexical) {
        return true;
    }
    let Some(home) = place
        .guard_home
        .map(PathBuf::from)
        .or_else(crate::browser_guard_origin::current_guard_home)
        .filter(|home| home.is_absolute() && home.parent().is_some())
    else {
        return false;
    };
    let user_home = place.home_dir.map(|user| normalized(Path::new(user)));
    // A Guard home that holds the user's home folder would turn every write
    // there into a state write; those stay with the write review.
    if user_home.is_some_and(|user| user.starts_with(normalized(&home))) {
        return false;
    }
    let homes = [Some(normalized(&home)), std::fs::canonicalize(&home).ok()];
    // A shell started inside the Guard home is a Guard-internal tool, not an
    // agent's workspace; its relative writes stay with the write review.
    if place.cwd.is_some_and(|cwd| {
        let cwd = normalized(Path::new(cwd));
        homes.iter().flatten().any(|home| cwd.starts_with(home))
    }) {
        return false;
    }
    [Some(named.clone()), resolved(&named)]
        .into_iter()
        .flatten()
        .any(|candidate| {
            homes
                .iter()
                .flatten()
                .any(|home| candidate.starts_with(home))
        })
}

/// The absolute form of a path: `~` is the user's home folder and a relative
/// path is read from the working directory.
fn absolute(path: &str, place: Place<'_>) -> Option<PathBuf> {
    if path == "~" {
        return place.home_dir.map(PathBuf::from);
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return place
            .home_dir
            .map(|home| Path::new(home).join(rest.trim_start_matches('/')));
    }
    let path = Path::new(path);
    if path.is_absolute() {
        return Some(path.to_path_buf());
    }
    place
        .cwd
        .map(Path::new)
        .filter(|cwd| cwd.is_absolute())
        .map(|cwd| cwd.join(path))
}

/// `path` with `.` and `..` folded away, without touching the disk.
fn normalized(path: &Path) -> PathBuf {
    let mut folded = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                folded.pop();
            }
            other => folded.push(other),
        }
    }
    folded
}

/// `path` with its nearest existing ancestor resolved, so a link into the
/// Guard home is read as the home.
fn resolved(path: &Path) -> Option<PathBuf> {
    let mut rest = Vec::new();
    let mut ancestor = path;
    loop {
        if let Ok(real) = std::fs::canonicalize(ancestor) {
            return Some(
                rest.iter()
                    .rev()
                    .fold(real, |acc: PathBuf, part| acc.join(part)),
            );
        }
        rest.push(ancestor.components().next_back()?.as_os_str());
        ancestor = ancestor.parent()?;
    }
}

#[cfg(test)]
#[path = "guard_surface_writes_tests.rs"]
mod tests;
