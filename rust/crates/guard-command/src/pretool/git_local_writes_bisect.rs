//! The steps of a `git bisect` session that name no commit: `start` with at
//! most its two terms, the `terms` and `log` reads, and a bare `reset`.
//!
//! Each step answers for the session already open in the repository. `start`
//! in an open session and `reset` check out the commit the session began
//! from, which Git records in `BISECT_START`; like any checkout that can
//! replace an ignored file, so the start-point proof runs on that commit.
//! `log` copies `BISECT_LOG` to standard output, and Git follows a link there,
//! so a link at either file keeps the review.

use super::super::super::git_session_probe::Probe;
use super::super::start::{reference, Target};
use super::{CHECKOUT_HOOKS, LIST_HOOKS};
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;

/// The hooks a proven session step runs and the commit it may check out,
/// resolved when the probe runs (`origin`).
pub(in super::super) fn step(rest: &[&str]) -> Option<(&'static [&'static str], Option<Target>)> {
    let hooks = match rest {
        ["start", options @ ..] if terms(options) => CHECKOUT_HOOKS,
        ["terms"] | ["log"] => LIST_HOOKS,
        ["reset"] => CHECKOUT_HOOKS,
        _ => return None,
    };
    Some((hooks, Some(Target::bisect_origin())))
}

/// Each term option at most once, with a plain name: no commit, path,
/// `--no-checkout`, `--first-parent` or `--` follows.
fn terms(options: &[&str]) -> bool {
    let plain = |value: &str| {
        !value.is_empty()
            && value.len() <= 64
            && !value.starts_with('-')
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    };
    let mut named = [false; 2];
    let mut words = options.iter();
    while let Some(option) = words.next() {
        let (name, attached) = match option.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (*option, None),
        };
        let slot = match name {
            "--term-old" | "--term-good" => 0,
            "--term-new" | "--term-bad" => 1,
            _ => return false,
        };
        let Some(value) = attached.or_else(|| words.next().copied()) else {
            return false;
        };
        if named[slot] || !plain(value) {
            return false;
        }
        named[slot] = true;
    }
    true
}

/// The commit a session step may check out: the branch or commit named in a
/// plain `BISECT_START`, or `HEAD` when no session is open, since a new
/// session starts from `HEAD` and a `reset` outside one checks out nothing.
/// `None` when either session file is a link or the name is not plain.
pub(in super::super) fn origin(probe: &Probe) -> Option<Target> {
    // Named from the Git directory, not `--git-path`, whose absolute answer
    // already follows a link at the file.
    let directory = probe.text(&["rev-parse", "--path-format=absolute", "--git-dir"])?;
    let directory = Path::new(&directory);
    if !Path::new(&directory).is_absolute() || !plain_or_missing(&directory.join("BISECT_LOG"))? {
        return None;
    }
    let start = directory.join("BISECT_START");
    if !plain_or_missing(&start)? {
        return None;
    }
    let mut name = String::new();
    match fs::File::open(&start) {
        Ok(file) => file.take(256).read_to_string(&mut name).ok()?,
        Err(error) if error.kind() == ErrorKind::NotFound => return Some(Target::revision("HEAD")),
        Err(_) => return None,
    };
    let name = name.trim_end_matches(['\n', '\r']);
    reference(name).then(|| Target::branch(name))
}

/// `Some(true)` for a regular file or none, `Some(false)` for anything else.
fn plain_or_missing(path: &Path) -> Option<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Some(metadata.is_file()),
        Err(error) if error.kind() == ErrorKind::NotFound => Some(true),
        Err(_) => None,
    }
}
