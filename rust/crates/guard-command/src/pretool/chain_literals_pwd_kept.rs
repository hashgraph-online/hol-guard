//! The working directory a command keeps under a name.
//!
//! `R=$(pwd); ls "$R"` and `cd /srv/app && R=$(git rev-parse
//! --show-toplevel); git -C "$R" status` look the directory up once and name
//! it later. Reading the lookup as an ordinary value leaves a stand-in that
//! says nothing about which folder it is, so the literal directory is written
//! in first and each later use is judged as the path it names.

use super::{literal_directory, project, TOPLEVEL_USE};
use std::borrow::Cow;

/// `command` with the directory it keeps written in, or `None` when it keeps
/// none or the directory is not known.
///
/// After a leading `cd` into a literal folder the shell reports that folder,
/// so the rest of the list is read from there: the `cd` itself stays in the
/// text. `allowed` still answers for each lookup, in the folder it runs in.
/// The folder can go away before the shell enters it, and a step that is not
/// joined to the `cd` by `&&` then runs where the shell already was, without
/// any name a skipped step would have set. Such a list counts only when
/// `stays` also allows those steps as a command of their own with that
/// directory written in.
pub(in crate::pretool::generic::chain_literals) fn written_in(
    command: &str,
    cwd: &str,
    home: Option<&str>,
    allowed: impl Fn(&str) -> bool,
    stays: impl Fn(&str) -> bool,
) -> Option<String> {
    if let Some((entered, folder)) = leading_cd(command, home) {
        let (before, rest) = command.split_at(entered);
        // `dirname` is given the whole path, so it prints the same anywhere.
        let there = |body: &str| {
            (body.starts_with("dirname ") && allowed(body))
                || allowed(&format!("cd {folder} && {body}"))
        };
        let placed = project(rest, &folder, there)?;
        if let Some(left) = left_by_a_failed_cd(before, rest) {
            let stayed = project(left, cwd, &allowed);
            if !stays(stayed.as_deref().unwrap_or(left).trim()) {
                return None;
            }
        }
        return Some(format!("{before}{placed}"));
    }
    keeps_directory(command)
        .then(|| project(command, cwd, allowed))
        .flatten()
}

/// The steps of `rest` that run although the `cd` in `before` failed, or
/// `None` when every step waits for it.
///
/// `&&` and `|` carry the failure on, so after `cd <dir> &&` the shell skips
/// to the first separator of another kind. A separator that is quoted counts
/// as well: what follows it does not read as a command and is not allowed.
fn left_by_a_failed_cd<'a>(before: &str, rest: &'a str) -> Option<&'a str> {
    if !before.ends_with("&&") {
        return Some(rest);
    }
    let bytes = rest.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        let next = bytes.get(at + 1);
        at += match bytes[at] {
            b'&' if next == Some(&b'&') => 2,
            b'|' if next == Some(&b'|') => return Some(&rest[at + 2..]),
            // `2>&1`, `<&3` and `&>file` are redirects.
            b'&' if next == Some(&b'>') || at > 0 && matches!(bytes[at - 1], b'>' | b'<') => 1,
            b';' | b'\n' | b'&' => return Some(&rest[at + 1..]),
            _ => 1,
        };
    }
    None
}

/// Whether a lookup of the directory, or of its worktree's root, is a value
/// the command assigns.
fn keeps_directory(command: &str) -> bool {
    ["$(pwd)", "`pwd`", TOPLEVEL_USE].iter().any(|lookup| {
        command
            .match_indices(lookup)
            .any(|(at, _)| command[..at].trim_end_matches('"').ends_with('='))
    })
}

/// The folder a leading `cd` enters and the byte its next step starts at.
///
/// The folder must be there, or the shell stays where it was. A path with an
/// empty or `.` part is printed differently from how it was typed, and `cd
/// --`, `cd -` and a relative path depend on more than the text.
fn leading_cd(command: &str, home: Option<&str>) -> Option<(usize, String)> {
    let rest = command.strip_prefix("cd ")?;
    let end = rest.find([';', '&', '\n', '|'])?;
    let after = &rest[end..];
    let joined = if after.starts_with("&&") {
        2
    } else if after.starts_with([';', '\n']) {
        1
    } else {
        return None;
    };
    let word = rest[..end].trim_matches([' ', '\t']);
    let bare = word
        .strip_prefix('"')
        .map_or(Some(word), |rest| rest.strip_suffix('"'))?;
    let folder: Cow<'_, str> = match (word.strip_prefix("~/"), home) {
        (Some(below), Some(home)) => format!("{home}/{below}").into(),
        _ => bare.into(),
    };
    let folder = folder.strip_suffix('/').unwrap_or(&folder);
    let plain = folder
        .strip_prefix('/')?
        .split('/')
        .all(|part| !part.is_empty() && part != ".");
    (plain && literal_directory(folder)).then(|| ("cd ".len() + end + joined, folder.to_owned()))
}

#[cfg(test)]
#[path = "chain_literals_pwd_kept_tests.rs"]
mod tests;
