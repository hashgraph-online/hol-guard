//! The command a wrapper word starts, for the screens that judge a segment by
//! its program.
//!
//! `caffeinate rm -rf .` and `ksh -c 'cd ../.. && ls'` start with a program
//! that does nothing by itself, and no rule matches the words behind it. The
//! sandbox would let the work inside the workspace be lost all the same, so
//! the inner command is held to what its plain spelling is held to. A wrapper
//! this does not know counts when the words after it are a destructive
//! command in full; any other unknown program is left as it is.

use super::removal::{self, ignore_probe::IgnoreProbe, inner_checkouts};
use super::{command_shape, cwd};
use crate::pretool::{executable_basename, script_content, PathContext};
use crate::{CanonicalCommandV1, CommandSegmentV1};
use guard_contracts::GuardExecutionEnvironmentV1;
use std::path::{Path, PathBuf};

/// Destructive programs a wrapper on no list may be handed by name.
const DESTRUCTIVE: &[&str] = &[
    "crontab",
    "dd",
    "find",
    "git",
    "kill",
    "killall",
    "launchctl",
    "pkill",
    "reboot",
    "rm",
    "rmdir",
    "shred",
    "shutdown",
    "systemctl",
    "truncate",
    "unlink",
];
/// Those that act on the machine and not on files.
const CONTROLS: &[&str] = &[
    "crontab",
    "kill",
    "killall",
    "launchctl",
    "pkill",
    "reboot",
    "shutdown",
    "systemctl",
];
/// Programs whose arguments are text or names, never a command they run.
pub(super) const TAKES_NO_COMMAND: &[&str] = &[
    "[", "ag", "cat", "diff", "echo", "egrep", "fgrep", "file", "git", "grep", "head", "ls", "man",
    "mkdir", "printf", "rg", "rm", "stat", "tail", "test", "touch", "type", "wc", "whereis",
    "which",
];
/// Programs known to run the command their arguments spell.
pub(in crate::pretool) const WRAPPERS: &[&str] = &[
    "busybox",
    "caffeinate",
    "chronic",
    "doas",
    "ionice",
    "script",
    "setarch",
    "stdbuf",
    "taskpolicy",
    "toybox",
    "unbuffer",
    "watch",
    "xcrun",
];
/// Programs whose own screens read the command they start.
const READ_ELSEWHERE: &[&str] = &["find", "xargs"];
pub(super) const SHELLS: &[&str] = &[
    "ash", "bash", "csh", "dash", "fish", "ksh", "mksh", "sh", "tcsh", "zsh",
];
/// Programs that replace what files hold without the command showing what is
/// lost. All but `wipe` are editors that take their orders from arguments, a
/// script or standard input. The orders can write over any file and start any
/// program, and no screen reads them, so only asking for the version or the
/// help is quiet.
const REPLACING: &[&str] = &[
    "ed",
    "emacs",
    "emacsclient",
    "ex",
    "gvim",
    "kak",
    "mvim",
    "nvim",
    "red",
    "rview",
    "rvim",
    "vi",
    "view",
    "vim",
    "vimdiff",
    "wipe",
];
/// How deep one started command may start another.
const MAX_DEPTH: usize = 4;

#[path = "workspace_contained_started_names.rs"]
pub(super) mod names;
use names::plain_name;

pub(super) fn edits_by_script(name: &str, arguments: &[String]) -> bool {
    name != "wipe" && REPLACING.contains(&name) && !asks_about_itself(arguments)
}

fn asks_about_itself(arguments: &[String]) -> bool {
    matches!(arguments, [word] if word == "--version" || word == "--help")
}

/// Whether a program replaces what files hold and the command does not show
/// what is lost.
fn replaces_content(name: &str, arguments: &[String]) -> bool {
    edits_by_script(name, arguments)
        || (name == "wipe" && !arguments.is_empty() && !asks_about_itself(arguments))
}

/// Each destructive command named in the arguments of `segment`, as the call
/// a wrapper such as `caffeinate` or `busybox` would make. A program that is
/// merely unknown names none and is not held for it. `also` lists the programs
/// the caller judges beside the destructive ones.
pub(super) fn named<'a>(
    name: &str,
    segment: &'a CommandSegmentV1,
    also: &'a [&'a str],
) -> impl Iterator<Item = (String, CommandSegmentV1)> + 'a {
    let arguments: &[String] = if TAKES_NO_COMMAND.contains(&name) {
        &[]
    } else {
        &segment.arguments
    };
    arguments
        .iter()
        .enumerate()
        .filter_map(move |(index, word)| {
            let program = plain_name(word);
            let judged = [DESTRUCTIVE, also].concat().contains(&program.as_str());
            judged.then(|| {
                let mut inner = segment.clone();
                inner.executable = Some(program.clone());
                inner.arguments = arguments[index + 1..].to_vec();
                inner.tokens = arguments[index..].to_vec();
                (program, inner)
            })
        })
}

/// The scripts a shell among the words of `segment` is given as text.
pub(super) fn scripts<'a>(name: &str, segment: &'a CommandSegmentV1) -> Vec<&'a str> {
    let arguments = &segment.arguments;
    if SHELLS.contains(&name) {
        return texts(name, arguments);
    }
    if TAKES_NO_COMMAND.contains(&name) {
        return Vec::new();
    }
    let words = arguments.iter().enumerate();
    words
        .map(|(at, word)| (at, plain_name(word)))
        .filter(|(_, shell)| SHELLS.contains(&shell.as_str()))
        .flat_map(|(at, shell)| texts(&shell, &arguments[at + 1..]))
        .collect()
}

fn texts<'a>(shell: &str, arguments: &'a [String]) -> Vec<&'a str> {
    if shell == "fish" {
        fish_texts(arguments)
    } else {
        script(arguments).into_iter().collect()
    }
}

/// The text of `-c`, which follows the last option.
fn script(arguments: &[String]) -> Option<&str> {
    let (mut takes_script, mut takes_value) = (false, false);
    for word in arguments {
        if std::mem::take(&mut takes_value) {
            continue;
        }
        let long = word.starts_with("--");
        if word.len() > 1 && word.starts_with(['-', '+']) {
            takes_script |= !long && word.starts_with('-') && word.contains('c');
            takes_value = match long {
                true => matches!(word.as_str(), "--rcfile" | "--init-file"),
                false => word.ends_with(['o', 'O']),
            };
        } else {
            // Without `-c` it is a script file, which has its own route.
            return takes_script.then_some(word);
        }
    }
    None
}

/// Every text `fish` runs: `-c` and `-C` may both be given, and repeated.
fn fish_texts(arguments: &[String]) -> Vec<&str> {
    let mut found = Vec::new();
    let mut words = arguments.iter().map(String::as_str);
    while let Some(word) = words.next() {
        if let Some(long) = word.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            let text = name.len() > 1
                && ["command", "init-command"]
                    .iter()
                    .any(|option| option.starts_with(name));
            let takes_value = text
                || ["debug", "debug-output", "features", "profile"]
                    .iter()
                    .any(|option| name.starts_with(option));
            let value = value.or_else(|| takes_value.then(|| words.next()).flatten());
            found.extend(value.filter(|_| text));
        } else if let Some(letters) = word.strip_prefix('-').filter(|word| !word.is_empty()) {
            let Some(at) = letters.find(['c', 'C', 'd', 'D', 'f', 'o', 'p']) else {
                continue;
            };
            let attached = &letters[at + 1..];
            let value = Some(attached)
                .filter(|text| !text.is_empty())
                .or_else(|| words.next());
            found.extend(value.filter(|_| letters[at..].starts_with(['c', 'C'])));
        } else {
            break;
        }
    }
    found
}

/// What the screens need to judge a removal.
#[derive(Clone, Copy)]
struct Place<'a> {
    workspace: &'a Path,
    context: PathContext<'a>,
    environment: Option<&'a GuardExecutionEnvironmentV1>,
}

/// Whether a command that a word of `model` starts keeps the review its plain
/// spelling keeps.
pub(super) fn keeps_review(
    model: &CanonicalCommandV1,
    workspace: &Path,
    context: PathContext<'_>,
    environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    let place = Place {
        workspace,
        context,
        environment,
    };
    starts_harm(model, place, 0)
}

/// `depth` is zero for the command as typed, whose own programs the other
/// screens judge except for editors, and more for a script a shell was given.
fn starts_harm(model: &CanonicalCommandV1, place: Place<'_>, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return true;
    }
    model.segments.iter().enumerate().any(|(index, segment)| {
        let name = segment
            .executable
            .as_deref()
            .map(executable_basename)
            .unwrap_or_default();
        if replaces_content(name, &segment.arguments)
            || (depth > 0 && loses_work(name, segment, model, index, true, place))
        {
            return true;
        }
        if READ_ELSEWHERE.contains(&name) {
            return false;
        }
        let known = WRAPPERS.contains(&name);
        named(name, segment, REPLACING)
            .any(|(program, inner)| loses_work(&program, &inner, model, index, known, place))
            || scripts(name, segment)
                .into_iter()
                .any(|text| script_keeps_review(text, place, depth))
    })
}

/// A script a shell is given is held to the shape and the losses the same
/// text is held to when typed. One the parser cannot read stays reviewed.
fn script_keeps_review(text: &str, place: Place<'_>, depth: usize) -> bool {
    if script_content::shell_text_spells_destructive_git(text) {
        return true;
    }
    let request = crate::CommandModelRequestV1 {
        command: text.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    };
    crate::parse_command(&request).map_or(true, |inner| {
        command_shape(&inner, place.workspace, Some(text)).is_none()
            || starts_harm(&inner, place, depth + 1)
    })
}

/// Whether `program`, started by a word of the segment at `index`, loses work
/// or acts on the machine. `known` says that a wrapper on the list starts it;
/// after any other program only a command that is destructive in full counts.
fn loses_work(
    program: &str,
    segment: &CommandSegmentV1,
    model: &CanonicalCommandV1,
    index: usize,
    known: bool,
    place: Place<'_>,
) -> bool {
    let arguments = &segment.arguments;
    match program {
        "git" => {
            let mut argv = vec!["git".to_owned()];
            argv.extend_from_slice(arguments);
            script_content::discards_work(&argv) || replaces_remote_history(arguments)
        }
        // The names a walk hands to a deletion are not known here.
        "find" => {
            arguments.iter().any(|word| word == "-delete")
                || arguments.windows(2).any(|pair| {
                    pair[0].starts_with("-exec") && executable_basename(&pair[1]) == "rm"
                })
        }
        "dd" => arguments.iter().any(|word| word.starts_with("of=")),
        "shred" => known && !arguments.is_empty(),
        "rm" | "rmdir" | "unlink" | "truncate" => {
            let recursive = program == "rm" && recurses(arguments);
            (known || recursive) && removes_work(arguments, recursive, model, index, place)
        }
        _ => known && (CONTROLS.contains(&program) || replaces_content(program, arguments)),
    }
}

fn recurses(arguments: &[String]) -> bool {
    arguments
        .iter()
        .take_while(|word| *word != "--")
        .any(|word| match word.strip_prefix("--") {
            Some(long) => long.starts_with('r') && "recursive".starts_with(long),
            None => word.starts_with('-') && word.contains(['r', 'R']),
        })
}

/// Whether the removal names the whole workspace, or, when it recurses, a
/// folder Git does not already ignore.
fn removes_work(
    arguments: &[String],
    recursive: bool,
    model: &CanonicalCommandV1,
    index: usize,
    place: Place<'_>,
) -> bool {
    let below = cwd::depths(model, place.workspace)
        .get(index)
        .copied()
        .unwrap_or(0);
    let mut options = true;
    let operands: Vec<&str> = arguments
        .iter()
        .map(String::as_str)
        .filter(|word| {
            if options && *word == "--" {
                options = false;
                return false;
            }
            !(options && word.starts_with('-'))
        })
        .collect();
    if operands
        .iter()
        .any(|operand| removal::broad_target(operand, place.workspace, below))
    {
        return true;
    }
    if !recursive || operands.is_empty() {
        return false;
    }
    let (Some(locations), Ok(root)) = (
        cwd::locations(model, place.workspace),
        place.workspace.canonicalize(),
    ) else {
        return true;
    };
    let Some(folders) = locations.get(index).filter(|found| !found.is_empty()) else {
        return true;
    };
    folders.iter().any(|folder| {
        operands
            .iter()
            .any(|operand| loses_folder(folder, operand, &root, place))
    })
}

fn loses_folder(folder: &Path, operand: &str, root: &Path, place: Place<'_>) -> bool {
    if operand.contains(['*', '?', '[', '{']) {
        return true;
    }
    let path: PathBuf = folder.join(operand);
    if let Err(error) = std::fs::symlink_metadata(&path) {
        return removal::metadata_error_keeps_review(&error);
    }
    removal::resolved(&path)
        .as_deref()
        .and_then(|path| path.strip_prefix(root).ok())
        .and_then(Path::to_str)
        .filter(|relative| !relative.is_empty())
        .is_none_or(|relative| {
            let mut ignore = IgnoreProbe::new(place.context, place.environment);
            !inner_checkouts::spare(relative, root, &mut ignore)
        })
}

/// Whether a `git` call pushes over or deletes what the remote holds.
fn replaces_remote_history(arguments: &[String]) -> bool {
    let mut words = arguments.iter().map(String::as_str);
    let verb = loop {
        match words.next() {
            Some("-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace") => {
                words.next();
            }
            Some(word) if word.starts_with('-') => {}
            Some(word) => break word,
            None => return false,
        }
    };
    verb == "push"
        && words.any(|word| {
            // Git takes a long option cut short.
            word.starts_with("--forc")
                || word.starts_with("--de")
                || word.starts_with("--m")
                || word.starts_with("--pru")
                || word.starts_with(['+', ':'])
                || (word.starts_with('-') && !word.starts_with("--") && word.contains(['f', 'd']))
        })
}

#[cfg(all(test, unix))]
#[path = "workspace_contained_started_tests.rs"]
mod tests;
