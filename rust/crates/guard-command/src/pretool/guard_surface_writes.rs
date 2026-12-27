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
/// Guard program or the desktop application. A link an earlier segment made
/// to Guard's surface counts too: a write through it lands in the surface.
pub(super) fn writes_guard_surface(model: &CanonicalCommandV1, place: Place<'_>) -> bool {
    let mut links: Vec<String> = Vec::new();
    for (index, segment) in model.segments.iter().enumerate() {
        let moved = moved_by(&model.segments[..index]);
        let reaches = written_paths(segment).iter().any(|path| {
            reaches_guard(path, &moved, place) || through_link(path, &links, &moved, place)
        });
        if reaches {
            return true;
        }
        links.extend(guard_links(segment, &moved, place));
    }
    false
}

/// The link names a `ln` segment makes to a path that reaches Guard's surface.
fn guard_links(segment: &CommandSegmentV1, moved: &Moved, place: Place<'_>) -> Vec<String> {
    if crate::command_compatibility::basename(segment) != "ln" {
        return Vec::new();
    }
    let words = operands(segment);
    let Some(link) = destination(segment, words.clone()) else {
        return Vec::new();
    };
    let points_in = words
        .iter()
        .filter(|word| **word != link)
        .any(|source| reaches_guard(source, moved, place));
    if points_in {
        vec![link]
    } else {
        Vec::new()
    }
}

/// Whether `path` is, or sits under, a link an earlier segment made to Guard.
fn through_link(path: &str, links: &[String], moved: &Moved, place: Place<'_>) -> bool {
    if links.is_empty() || path.contains('$') || path.contains('`') {
        return false;
    }
    let written = destinations(path, moved, place);
    links.iter().any(|link| {
        let made = destinations(link, moved, place);
        made.iter().any(|made| {
            let made = normalized(made);
            written
                .iter()
                .any(|written| normalized(written).starts_with(&made))
        })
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
        // The script is the first operand unless `-e`, `-f` or their long
        // forms carry it; those values are scripts, never destinations.
        let scripted = segment.arguments.iter().any(|argument| {
            matches!(argument.as_str(), "-e" | "-f")
                || argument.starts_with("--expression")
                || argument.starts_with("--file")
        });
        let files = operands_skipping(segment, &["-e", "-f", "--expression", "--file"]);
        paths.extend(files.into_iter().skip(usize::from(!scripted)));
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
    operands_skipping(segment, &[])
}

/// [`operands`], also leaving out the value that follows any of `valued`.
fn operands_skipping(segment: &CommandSegmentV1, valued: &[&str]) -> Vec<String> {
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
        if valued.contains(&argument.as_str()) {
            skip_next = true;
            continue;
        }
        if argument.starts_with('-') && argument != "-" {
            continue;
        }
        found.push(argument.clone());
    }
    found
}

/// The files the segment's redirections write, read from the shell syntax so
/// a quoted `>` stays argument text. `/dev/null` writes nothing a user could
/// lose, and descriptor duplication (`2>&1`) names no file.
fn redirect_targets(segment: &CommandSegmentV1) -> Vec<String> {
    crate::command_structure::extract_command_redirects(&segment.text, &[])
        .into_iter()
        .filter(|redirect| redirect.operator.contains('>'))
        .map(|redirect| redirect.target)
        .filter(|target| !target.starts_with('&') && target != "/dev/null")
        .collect()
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
    let targets = destinations(path, moved, place);
    if targets.is_empty() {
        return false;
    }
    let named: Vec<PathBuf> = targets.iter().map(|target| normalized(target)).collect();
    if named
        .iter()
        .any(|named| names_guard_state(&named.to_string_lossy()))
    {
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
    // agent's workspace; its relative writes stay with the write review. An
    // absolute destination, or one after an earlier `cd`, is judged by where
    // it points.
    if relative
        && !moved_away
        && place.cwd.is_some_and(|cwd| {
            let cwd = normalized(Path::new(cwd));
            homes.iter().flatten().any(|home| cwd.starts_with(home))
        })
    {
        return false;
    }
    targets.iter().zip(&named).any(|(target, named)| {
        [Some(named.clone()), resolved(named), resolved(target)]
            .into_iter()
            .flatten()
            .any(|candidate| {
                homes
                    .iter()
                    .flatten()
                    .any(|home| candidate.starts_with(home))
            })
    })
}

/// The places a written path can be: from the working directory, and from
/// each directory an earlier `cd` could have entered. A path that is not
/// relative has one place.
fn destinations(path: &str, moved: &Moved, place: Place<'_>) -> Vec<PathBuf> {
    let relative = !path.starts_with(['/', '~', '\\']) && path.as_bytes().get(1) != Some(&b':');
    let moved_away = !moved.bases.is_empty() || moved.unknown;
    let mut found = Vec::new();
    if !relative || !moved_away || moved.unknown {
        found.extend(absolute(path, place));
    }
    if relative {
        for base in &moved.bases {
            let from_base = format!("{}/{path}", base.trim_end_matches('/'));
            found.extend(absolute(&from_base, place));
        }
    }
    found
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
