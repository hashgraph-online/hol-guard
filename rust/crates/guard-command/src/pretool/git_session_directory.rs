//! When a home library folder may be measured from the session's own folder.
//!
//! A chain such as `cd src && ls; cd .. && git log` is also judged for the
//! case where `cd src` failed, so the Git read is judged one folder above the
//! session. When that folder is home, every library folder below home sits
//! "inside the current folder", and an ordinary `~/.local/lib` on the
//! library search path stops the read.
//!
//! This is the one place that lifts that stop, and it is an allow list: each
//! of the following has to be proven, and whatever is not proven keeps the
//! answer the judged folder gives.
//!
//! - The call is one plain climb, see [`climb_depth`]: into a folder of the
//!   session, a listing, back out, and one Git read. No part of it can write,
//!   copy, link or download anything.
//! - The call names no folder, and the folder the hook reported is the
//!   session's, see [`reported`].
//! - The read lands in the session's folder or, when the first step fails, in
//!   home, and Git finds no checkout in home or above it.
//! - Every library folder is trusted from, and lies apart from, every
//!   worktree of the session's repository, see [`git_session_checkouts`].
//!
//! [`git_session_checkouts`]: super::git_session_checkouts

use super::generic::call_directory::{names_call_directory, sole_command};
use super::git_session_checkouts::{lies_apart, no_checkout_around, worktrees_around};
use super::trusted_location::trusted_library_search_path;
use super::PathContext;
use serde_json::Value;
use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};

/// Set on a payload whose `cwd` is the folder the command runs in rather than
/// the one the hook reported. It can only withhold the session's folder.
pub const COMMAND_DIRECTORY_FIELD: &str = "guard_command_directory";

/// A proven climb: the session it starts from, and how many folders above it
/// the read lands in when the first step fails.
#[derive(Clone, Debug, PartialEq)]
struct Climb {
    session: PathBuf,
    depth: usize,
}

thread_local! {
    /// The outer `None` is no evaluation, the inner one an unproven call.
    static CLIMB: RefCell<Option<Option<Climb>>> = const { RefCell::new(None) };
}

/// Puts back what was recorded before, when this evaluation changed it.
pub(super) struct Scope(Option<Option<Option<Climb>>>);

impl Drop for Scope {
    fn drop(&mut self) {
        if let Some(before) = self.0.take() {
            CLIMB.with(|climb| *climb.borrow_mut() = before);
        }
    }
}

/// Record the whole call for one evaluation. An evaluation inside another
/// judges a part of the same call, perhaps in a folder the command moved to,
/// so the outer record stays and a part can never prove more than the whole.
/// One that names a folder withholds the record while it is judged.
#[must_use]
pub(super) fn scope(payload: &Value, context: &PathContext<'_>) -> Scope {
    CLIMB.with(|climb| {
        let mut climb = climb.borrow_mut();
        if climb.is_none() {
            return Scope(Some(climb.replace(proven_climb(payload, context))));
        }
        Scope(names_a_folder(payload).then(|| climb.replace(None)))
    })
}

fn names_a_folder(payload: &Value) -> bool {
    payload.get(COMMAND_DIRECTORY_FIELD).is_some() || names_call_directory(payload)
}

fn proven_climb(payload: &Value, context: &PathContext<'_>) -> Option<Climb> {
    // A relative `cd` searches `CDPATH` first, and could enter another folder.
    if !context.cdpath_unset {
        return None;
    }
    let session = reported(payload, context.cwd)?;
    let depth = climb_depth(&sole_command(payload)?, &session)?;
    // The shell drops the last names of the folder as it is spelled, so a
    // session reached through a link climbs beside the link.
    let landing = |folder: &Path| fs::canonicalize(folder.ancestors().nth(depth)?).ok();
    let real = landing(&fs::canonicalize(&session).ok()?)?;
    let spelled = [session.as_path(), Path::new(context.cwd?)];
    if spelled
        .iter()
        .any(|folder| landing(folder).as_ref() != Some(&real))
    {
        return None;
    }
    Some(Climb { session, depth })
}

fn reported(payload: &Value, cwd: Option<&str>) -> Option<PathBuf> {
    if names_a_folder(payload) {
        return None;
    }
    let hook = Path::new(payload.get("cwd")?.as_str()?);
    let cwd = Path::new(cwd?);
    if !hook.is_absolute() || !cwd.is_absolute() {
        return None;
    }
    (fs::canonicalize(hook).ok()? == fs::canonicalize(cwd).ok()?).then(|| hook.to_path_buf())
}

/// How many folders above the session a climb may land in, for a command that
/// is exactly `cd FOLDER`, any number of plain `ls`, `cd ..` back out of
/// FOLDER, and one Git read, joined by `&&` or `;`.
///
/// FOLDER is a relative path of real folders below the session, with no link,
/// no hidden name and no `.` or `..`. The way back has one `..` for each of
/// its names. The read therefore runs in the session's folder, or that many
/// folders above it when the first `cd` fails, and nowhere else.
fn climb_depth(command: &str, session: &Path) -> Option<usize> {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b" ._/-;&".contains(&byte);
    if command.len() > 1024 || !command.bytes().all(plain) {
        return None;
    }
    let steps = command.replace("&&", ";");
    if steps.contains('&') {
        return None;
    }
    let steps: Vec<Vec<&str>> = steps
        .split(';')
        .map(|step| step.split(' ').filter(|word| !word.is_empty()).collect())
        .collect();
    let [enter, listings @ .., leave, read] = steps.as_slice() else {
        return None;
    };
    let (["cd", folder], ["cd", back]) = (enter.as_slice(), leave.as_slice()) else {
        return None;
    };
    let mut entered = session.to_path_buf();
    let mut depth = 0;
    for name in folder.split('/') {
        if name.is_empty() || name.starts_with(['.', '-']) {
            return None;
        }
        entered.push(name);
        if !fs::symlink_metadata(&entered).ok()?.is_dir() {
            return None;
        }
        depth += 1;
    }
    (back.split('/').count() == depth
        && back.split('/').all(|name| name == "..")
        && listings.iter().all(|step| plain_listing(step))
        && plain_git_read(read))
    .then_some(depth)
}

fn plain_listing(step: &[&str]) -> bool {
    let flags = |word: &&str| {
        word.strip_prefix('-').is_some_and(|letters| {
            !letters.is_empty() && letters.bytes().all(|b| b"laAhF1".contains(&b))
        })
    };
    step.split_first()
        .is_some_and(|(program, words)| *program == "ls" && words.iter().all(flags))
}

/// `git log` or `git status` with options that only shape what is printed.
fn plain_git_read(step: &[&str]) -> bool {
    let count = |word: &str| {
        word.strip_prefix('-').is_some_and(|digits| {
            (1..=6).contains(&digits.len()) && digits.bytes().all(|byte| byte.is_ascii_digit())
        })
    };
    match step {
        ["git", "log", options @ ..] => options
            .iter()
            .all(|word| *word == "--oneline" || count(word)),
        ["git", "status", options @ ..] => {
            options.iter().all(|word| matches!(*word, "--short" | "-s"))
        }
        _ => false,
    }
}

/// Whether every entry of a library search path Git would inherit is trusted
/// from the judged folder, or from the session's repository for a proven
/// climb judged in home.
pub(super) fn trusted_library_path(value: &str, home: &Path, cwd: &Path) -> bool {
    trusted_library_search_path(value, home, cwd)
        || CLIMB
            .with(|climb| climb.borrow().clone().flatten())
            .is_some_and(|climb| trusted_after_climb(value, home, cwd, &climb).unwrap_or(false))
}

/// `None` is a check that could not be made, which keeps the stop.
fn trusted_after_climb(value: &str, home: &Path, cwd: &Path, climb: &Climb) -> Option<bool> {
    let resolved_home = fs::canonicalize(home).ok()?;
    let session = fs::canonicalize(&climb.session).ok()?;
    if fs::canonicalize(cwd).ok()? != resolved_home
        || session.ancestors().nth(climb.depth)? != resolved_home
        || !no_checkout_around(home)
        || !no_checkout_around(&resolved_home)
    {
        return Some(false);
    }
    let worktrees = worktrees_around(&climb.session, &session)?;
    let trusted = |folder: &Path| trusted_library_search_path(value, home, folder);
    Some(
        trusted(&climb.session)
            && worktrees.iter().all(|worktree| {
                trusted(worktree)
                    && value
                        .split(':')
                        .all(|entry| lies_apart(Path::new(entry), worktree))
            }),
    )
}

#[cfg(all(test, unix))]
#[path = "git_session_directory_test_home.rs"]
pub(super) mod test_home;

#[cfg(all(test, unix))]
#[path = "git_session_directory_tests.rs"]
mod tests;
