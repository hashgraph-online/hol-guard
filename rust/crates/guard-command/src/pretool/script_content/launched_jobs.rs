//! A command list whose steps stand behind `nohup` or another launcher this
//! scan counts past, read as the list those launchers run.
//!
//! `nohup python3 tools/report.py &` starts the program `python3
//! tools/report.py` starts. The launcher alone and the `&` alone were each
//! read already, but not the two together, nor a launcher behind another step
//! such as `sleep 1; nohup node server.js`. The launch then looked like a
//! program nobody opened, and the command stopped with no approval to give it.

use std::path::{Component, Path, PathBuf};

use super::{
    background_moves_shell, command_word, job_separators, moves_shell, sequential_jobs, PathContext,
};
use crate::{native_command_controls, CanonicalCommandV1};

/// A command without its launchers, and the folder it runs in when a `cd` in
/// front of it moved the shell.
pub(in crate::pretool) struct Launched {
    pub(in crate::pretool) command: CanonicalCommandV1,
    entered: Option<String>,
}

impl Launched {
    pub(in crate::pretool) fn context<'a>(&'a self, context: PathContext<'a>) -> PathContext<'a> {
        PathContext {
            cwd: self.entered.as_deref().or(context.cwd),
            ..context
        }
    }
}

/// The commands `model` runs with every launcher and redirect taken off, for
/// the checks that open a script and stop on what it does.
///
/// `nohup bash send.sh > send.log 2>&1 &` runs the same file `bash send.sh`
/// does, so a script the plain launch is stopped for stops here too. Those
/// checks open no relative script behind a `cd`, so what follows one is read
/// again as a command of its own, in the folder the `cd` enters. The result
/// only ever adds a stop: the file a redirect names is judged from the command
/// as it was written.
pub(in crate::pretool) fn behind_launchers(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Vec<Launched> {
    let text = &model.normalized_text;
    if text.contains("<<") {
        return Vec::new();
    }
    let bare = native_command_controls::without_redirections(text);
    let Some(read) = strip(&bare, false) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    let mut add = |command: &str, entered: Option<String>| {
        let request = serde_json::from_value(serde_json::json!({ "command": command })).ok();
        if let Some(command) = request.and_then(|request| crate::parse_command(&request).ok()) {
            found.push(Launched { command, entered });
        }
    };
    add(&read.text, None);
    if let Some(change) = &read.change {
        let after = &read.text[change.ends..];
        let command = after.trim_start_matches([';', '&', '|', ' ', '\t', '\n']);
        // A `cd` that fails leaves the shell where it was. Behind `&&` alone
        // nothing runs then, but a later `;` or `||` goes on.
        if native_command_controls::goes_on_after_a_failure(after.trim_end()) {
            add(command, None);
        }
        if let Some(folder) = change.folder(context) {
            add(command, Some(folder));
        }
    }
    found
}

/// Whether every folder a launcher in `text` starts its program in is one the
/// scripts can be read from now. One a step before it makes is not there yet.
pub(super) fn launches_from_known_folders(text: &str, context: PathContext<'_>) -> bool {
    strip(text, true).is_some_and(|read| {
        read.change
            .is_none_or(|change| change.is_certain(context) && change.folder(context).is_some())
    })
}

/// `text` with every job read in the foreground and every step without its
/// launcher, or `None` when no step has one.
///
/// A step whose program would be a shell builtin such as `cd` or `eval` once
/// the launcher is gone keeps the whole text unread: `nohup cd app` starts a
/// program of that name and leaves the shell where it was. A here-document or
/// an input redirect can hold the program itself, so a text with one is not
/// read here either. Neither is a shell given its commands as an argument,
/// which the reader of `timeout 5 bash -c '...'` owns and holds to more.
pub(super) fn without_launchers(text: &str) -> Option<String> {
    strip(text, true).map(|read| read.text)
}

/// A command list with its launchers taken off.
struct Read {
    text: String,
    change: Option<FolderChange>,
}

/// The one plain `cd` in front of a launcher.
struct FolderChange {
    target: String,
    /// Where the step ends in [`Read::text`].
    ends: usize,
}

impl FolderChange {
    /// Whether the shell's own surroundings leave the folder as read here. The
    /// shell may have another home folder than the one Guard knows, and a
    /// `CDPATH` it inherited sends a relative `cd` elsewhere. Looking for a
    /// harmful script does not wait for this; taking a refusal away does.
    fn is_certain(&self, context: PathContext<'_>) -> bool {
        match self.target.split('/').next() {
            Some("~") => context.shell_home_matches,
            Some("" | "." | "..") => true,
            _ => context.cdpath_unset,
        }
    }

    /// The folder the step enters, when it is there.
    fn folder(&self, context: PathContext<'_>) -> Option<String> {
        let home = || context.home_dir.map(PathBuf::from);
        let path = match self.target.strip_prefix('~') {
            Some("") => home()?,
            Some(below) => home()?.join(below.strip_prefix('/')?),
            None => PathBuf::from(context.cwd?).join(&self.target),
        };
        let folder = std::fs::canonicalize(&path).ok()?;
        // The shell takes `link/..` back to where the link is, and the file
        // system to the parent of what it points at.
        if std::fs::canonicalize(without_dots(&path)).ok()? != folder {
            return None;
        }
        folder
            .is_dir()
            .then(|| folder.to_str().map(str::to_owned))?
    }
}

/// `path` with each `..` taking off the part written before it.
fn without_dots(path: &Path) -> PathBuf {
    let mut walked = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                walked.pop();
            }
            Component::CurDir => {}
            part => walked.push(part),
        }
    }
    walked
}

/// Whether `text` names the setting that says where home is, or the one that
/// moves a relative `cd`. Using `$HOME` leaves it as it was.
fn may_move_folders(text: &str) -> bool {
    let bare = text.replace(['\'', '"', '\\'], "");
    let bare = bare.replace("${HOME}", "").replace("$HOME", "");
    bare.contains("CDPATH")
        || bare
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|word| word == "HOME")
}

/// The folder a step that is only `cd FOLDER` names in plain characters.
fn plain_target(step: &str) -> Option<String> {
    let target = step.trim().strip_prefix("cd ")?.trim();
    // Single quotes keep `$HOME` as the name of a folder, which the check for
    // plain characters refuses.
    let literal = target.starts_with('\'');
    let target = ['"', '\'']
        .into_iter()
        .find_map(|quote| target.strip_prefix(quote)?.strip_suffix(quote))
        .filter(|inner| !inner.starts_with('~'))
        .unwrap_or(target);
    let target = match target.strip_prefix("$HOME") {
        Some(below) if !literal && (below.is_empty() || below.starts_with('/')) => {
            format!("~{below}")
        }
        _ => target.to_owned(),
    };
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | '~');
    (!target.is_empty() && !target.starts_with('-') && target.chars().all(plain)).then_some(target)
}

/// Whether a step may leave the shell in another folder than the one before
/// it. `source` and `eval` run text that can hold a `cd`, and so can a group
/// or a function, whose steps are not followed here.
fn may_change_folder(step: &str) -> bool {
    let mut step = step.trim_start();
    // `LC_ALL=C cd app` is a `cd` too.
    while let Some((word, rest)) = step.split_once([' ', '\t']) {
        if !word.contains('=') {
            break;
        }
        step = rest.trim_start();
    }
    command_word(step).is_some_and(|word| {
        word.contains(['\'', '"', '\\', '`', '$', '(', '{'])
            || matches!(
                word,
                "cd" | "pushd" | "popd" | "source" | "." | "eval" | "exec" | "trap" | "alias"
            )
    })
}

/// `text` without its launchers. With `asks`, the reading takes a refusal
/// away, so a launcher with options nobody here reads and a shell given its
/// commands as an argument keep the whole text unread.
///
/// A launch the checks for a harmful script could not follow stays unread
/// too: one behind more than one plain `cd`, and one that climbs out of its
/// folder with `..`, which those checks open no file through.
fn strip(text: &str, asks: bool) -> Option<Read> {
    if text.contains('<') || may_move_folders(text) || background_moves_shell(text) {
        return None;
    }
    let list = match job_separators(text)?.1.is_empty() {
        true => text.to_owned(),
        false => sequential_jobs(text)?,
    };
    let steps = crate::parser_segments::split_execution_segments(&list, cfg!(windows)).ok()?;
    let chars: Vec<char> = list.chars().collect();
    let mut read = String::new();
    let mut from = 0;
    let mut change: Option<FolderChange> = None;
    let mut lost = false;
    let groups = |c: &char| matches!(c, '(' | ')' | '{' | '}');
    let (mut ended, mut grouped) = (0, false);
    for step in &steps {
        // The `cd` in `true || cd app` may never run, and one in a pipeline
        // moves a shell of its own.
        let between = chars.get(ended..step.start)?;
        let conditional = between.contains(&'|');
        grouped |= between.iter().any(groups);
        ended = step.end;
        let words: String = chars.get(step.start..step.end)?.iter().collect();
        let Some(body) = crate::native_command_controls::behind_launcher_prefix(&words) else {
            if asks
                && command_word(&words)
                    .is_some_and(native_command_controls::is_named_like_a_launcher)
            {
                return None;
            }
            if may_change_folder(&words) {
                let target = plain_target(&words).filter(|_| change.is_none() && !conditional);
                lost |= target.is_none();
                let before: String = chars.get(from..step.end)?.iter().collect();
                // A launch before this step still ran in the folder it had.
                if let Some(target) = target {
                    change = Some(FolderChange {
                        target,
                        ends: read.len() + before.len(),
                    });
                }
            }
            continue;
        };
        if lost || body.contains("../") || body.contains("/..") {
            return None;
        }
        if command_word(body).is_none_or(moves_shell) || asks && spells_shell_text(body) {
            return None;
        }
        read.extend(chars.get(from..step.start)?);
        read.push_str(body);
        from = step.end;
    }
    grouped |= chars.get(ended..)?.iter().any(groups);
    // What follows a `cd` inside a group is not a command of its own.
    if from == 0 || grouped && change.is_some() {
        return None;
    }
    read.extend(&chars[from..]);
    Some(Read { text: read, change })
}

/// Whether `body` starts a shell with anything but a plain script name after
/// it, as in `bash -c 'eval ls'` or `/bin/sh -l run.sh`. The checks for a
/// harmful script open none behind `busybox sh`, so that one counts too.
fn spells_shell_text(body: &str) -> bool {
    let mut words = body
        .split_whitespace()
        .map(|word| word.replace(['\'', '"', '\\'], ""));
    let program = words.next().unwrap_or_default();
    let name = program.rsplit('/').next().unwrap_or_default();
    let name = name.trim_end_matches(".exe");
    matches!(name, "busybox" | "toybox")
        || name.ends_with("sh")
            && words
                .next()
                .is_none_or(|word| word.starts_with(['-', '+', '$', '`']))
}

#[cfg(test)]
#[path = "launched_jobs_tests.rs"]
mod tests;
