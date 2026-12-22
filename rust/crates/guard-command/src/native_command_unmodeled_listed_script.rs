//! The directory a list enters before it launches anything, and a launch in
//! it that names its script file.
//!
//! `cd app && for n in 1 2; do python3 tool.py $n; done > out.txt` runs the
//! script `python3 tool.py 1` runs from `app`. On its own that launch reaches
//! review, and so does the same list without the redirect. With it the
//! launches had no segments, so the script looked like one nobody opened and
//! the command blocked outright with no approval left to give it.

use super::inline_sources::shell_word;
use super::{file_name, loadable, split_unquoted, writes_a_named_file};
use crate::pretool::PathContext;
use std::path::{Component, PathBuf};

/// What a launch that names a script file hands the owner scan.
pub(super) struct ListedScript {
    /// The script's text, empty when this scan did not read it.
    pub sources: Vec<String>,
    /// The script was not read, so a program the user turned off cannot be
    /// ruled out as one it starts.
    pub unread: bool,
}

/// Whether an unquoted `&` sends part of a list to the background. A job runs
/// beside the commands after it, so their order proves nothing about what a
/// script holds when it starts.
pub(super) fn has_a_background_job(shell: &str) -> bool {
    let Some(pieces) = split_unquoted(shell, |character| character == '&') else {
        return true;
    };
    // `&&` splits off an empty piece; a lone `&` does not.
    let mut index = 0;
    while index + 1 < pieces.len() {
        if index + 2 >= pieces.len() || !pieces[index + 1].is_empty() {
            return true;
        }
        index += 2;
    }
    false
}

/// The launch when it is an interpreter naming a literal script file that is
/// modelled exactly standing alone, and no redirect in `text`, the whole
/// command, writes that file. A program that arrives on standard input
/// (`curl ... | bash`), a script path an expansion builds and a script the
/// same command writes are none of these.
pub(super) fn listed_script(
    launch: &str,
    commands: &[&str],
    text: &str,
    context: PathContext<'_>,
) -> Option<ListedScript> {
    let words: Vec<&str> = split_unquoted(launch, char::is_whitespace)?
        .into_iter()
        .filter(|word| !word.is_empty())
        .skip_while(|word| super::inline_sources::sets_a_variable(word))
        .collect();
    let named = loadable::loadable_prefix(&words)?;
    let [_, .., script] = named else {
        return None;
    };
    literal_path(script)?;
    let script = file_name(script);
    if writes_a_named_file(text, &named.join(" "))
        || commands.iter().any(|peer| may_write(peer, &script))
        || !crate::pretool::models_exactly(launch, context)
    {
        return None;
    }
    let request = serde_json::from_value(serde_json::json!({ "command": launch })).ok()?;
    let model = crate::parse_command(&request).ok()?;
    // The launch reader reports no programs at all for a shell script it did
    // not open, so a shell is asked only through the reader that opened one.
    let shell = matches!(
        file_name(named[0]).as_str(),
        "sh" | "bash" | "dash" | "zsh" | "ksh"
    );
    let sources = if shell {
        crate::pretool::sole_shell_script_source(&model, context).map(|text| vec![text])
    } else {
        crate::pretool::sole_launch_sources(&model, context).filter(|read| !read.is_empty())
    };
    // What another program of the list writes is not in this text, so the
    // script may not hold what was read here by the time it starts.
    let replaceable = commands
        .iter()
        .any(|peer| !launches(peer, launch) && !leaves_files_alone(peer));
    Some(ListedScript {
        unread: sources.is_none() || replaceable,
        sources: sources.unwrap_or_default(),
    })
}

/// Whether the command is this launch, alone or behind a launcher such as
/// `timeout 60`.
fn launches(peer: &str, launch: &str) -> bool {
    peer.trim() == launch.trim()
        || crate::native_command_controls::behind_launcher_prefix(peer)
            .is_some_and(|body| body.trim() == launch.trim())
}

/// Whether the command only moves the shell, sets variables, or prints. Any
/// other program, an interpreter above all, can write a file it never names.
/// Redirects are judged on their own, by `writes_a_named_file`.
fn leaves_files_alone(peer: &str) -> bool {
    // A substitution inside quotes stays part of the command that holds it.
    // `${NAME:=value}` sets a variable wherever it is written.
    let assigns = peer
        .match_indices("${")
        .any(|(start, _)| peer[start..].split('}').next().unwrap_or("").contains('='));
    if peer.contains("$(") || peer.contains('`') || assigns || chooses_a_program(peer) {
        return false;
    }
    super::inline_sources::run_word(peer).is_some_and(|word| {
        matches!(
            word,
            "" | "$"
                | "for"
                | "done"
                | "fi"
                | "cd"
                | "pushd"
                | "popd"
                | "export"
                | "unset"
                | "set"
                | "read"
                | "wait"
                | "exit"
                | "break"
                | "continue"
                | "true"
                | "false"
                | ":"
                | "["
                | "[["
                | "test"
                | "echo"
                | "printf"
                | "sleep"
                | "date"
                | "pwd"
                | "seq"
                | "ls"
                | "cat"
                | "head"
                | "tail"
                | "grep"
                | "wc"
                | "cut"
                | "tr"
        )
    })
}

/// Whether a builtin that fills a variable by name (`read PATH`,
/// `for PATH in ./bin`, `printf -v PATH`) could change which program a later
/// name runs or what it loads. Every variable that does is spelled in
/// capitals, apart from the lists zsh ties to them.
fn chooses_a_program(peer: &str) -> bool {
    let Some(words) = split_unquoted(peer, char::is_whitespace) else {
        return true;
    };
    let words: Vec<&str> = words.into_iter().filter(|word| !word.is_empty()).collect();
    let harmless = |name: &str| {
        name.bytes().any(|byte| byte.is_ascii_lowercase())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            && !matches!(name, "path" | "cdpath" | "fpath" | "module_path")
    };
    let Some(at) = words
        .iter()
        .position(|word| matches!(*word, "read" | "for" | "printf" | "wait" | "set"))
    else {
        return false;
    };
    let given = &words[at + 1..];
    match words[at] {
        "for" => !given.first().is_some_and(|name| harmless(name)),
        // An option that takes a value leaves that value among the names,
        // where a number or a quoted word is not a harmless one.
        "read" => !given
            .iter()
            .all(|word| matches!(*word, "-r" | "-s") || harmless(word)),
        "set" => !given.iter().all(|word| {
            matches!(
                *word,
                "-e" | "-u" | "-x" | "-eu" | "-euo" | "-o" | "pipefail"
            )
        }),
        _ => given.iter().any(|word| {
            let word = word.trim_start_matches(['\'', '"', '\\']);
            word.starts_with("-v") || word.starts_with("-p")
        }),
    }
}

/// Whether another command of the list names the script and is not known to
/// leave it alone, as `tee run.sh`, `cp new.sh run.sh` and `curl -o run.sh`
/// are not.
///
/// A substitution runs before the command that holds it, so
/// `bash run.sh "$(cp new.sh run.sh)"` replaces what it launches.
fn may_write(peer: &str, script: &str) -> bool {
    if peer
        .find("$(")
        .or_else(|| peer.find('`'))
        .is_some_and(|start| peer[start..].contains(script))
    {
        return true;
    }
    let Some(words) = split_unquoted(peer, char::is_whitespace) else {
        return true;
    };
    let words: Vec<&str> = words
        .into_iter()
        .filter(|word| !word.is_empty())
        .skip_while(|word| super::inline_sources::sets_a_variable(word))
        .collect();
    let body = crate::native_command_controls::behind_launcher_prefix(peer);
    let reads = matches!(words.first(), None | Some(&("chmod" | "test" | "[" | "[[")))
        || loadable::loadable_prefix(&words).is_some()
        || body.is_some_and(|body| {
            split_unquoted(body, char::is_whitespace).is_some_and(|words| {
                let words: Vec<&str> = words.into_iter().filter(|word| !word.is_empty()).collect();
                loadable::loadable_prefix(&words).is_some()
            })
        });
    !reads && words.iter().any(|word| names_the_file(word, script))
}

/// Whether a word names the file on its own, as the value of an option
/// (`--output=run.sh`) or attached to a short one (`-sorun.sh`).
fn names_the_file(word: &str, script: &str) -> bool {
    word.split('=').any(|part| file_name(part) == script)
        || (word.starts_with(['-', '\'', '"', '\\']) && file_name(word).ends_with(script))
}

/// The directory a list enters before it runs anything else, `Some(None)`
/// for a list that never leaves the one it starts in. `None` when the text
/// does not settle where a launch runs: a directory this scan cannot name or
/// find, or one entered later, in a group, in a pipe or in the background.
pub(super) fn entered_first(
    shell: &str,
    commands: &[&str],
    context: PathContext<'_>,
) -> Option<Option<String>> {
    let mut directory: Option<PathBuf> = None;
    let mut count = 0;
    for command in commands {
        let words: Vec<&str> = split_unquoted(command, char::is_whitespace)?
            .into_iter()
            .filter(|word| !word.is_empty())
            .collect();
        match words.as_slice() {
            ["cd", target] => {
                let from = directory.clone().or_else(|| context.cwd.map(PathBuf::from));
                directory = Some(entered(target, from, context)?);
            }
            ["export" | "unset", ..] => {}
            words
                if words
                    .iter()
                    .all(|word| super::inline_sources::sets_a_variable(word)) => {}
            _ => break,
        }
        count += 1;
    }
    if commands[count..]
        .iter()
        .any(|command| super::inline_sources::changes_directory(command))
    {
        return None;
    }
    if directory.is_none() {
        return Some(None);
    }
    // `(cd app && ...); python3 tool.py` leaves `app` again, and `cd app |
    // ...` or `cd app & ...` never enters it.
    let last = commands[count - 1];
    let end = last.as_ptr() as usize - shell.as_ptr() as usize + last.len();
    let (setup, rest) = shell.split_at_checked(end)?;
    let rest = rest.trim_start_matches([' ', '\t']);
    let sequenced = rest.is_empty()
        || rest.starts_with("&&")
        || rest.starts_with("||")
        || rest.starts_with([';', '\n']);
    let grouped = setup.contains(['(', '{', '`']);
    // `cd a || cd ../b` enters the second only when the first fails.
    let conditional = setup.contains("||");
    let detached = setup
        .replace("&&", "")
        .replace("||", "")
        .contains(['&', '|']);
    (sequenced && !grouped && !conditional && !detached)
        .then(|| {
            let path = std::fs::canonicalize(directory?).ok()?;
            path.to_str().map(str::to_owned)
        })
        .flatten()
        .map(Some)
}

/// The existing directory `cd target` enters from `from`. A bare relative
/// name can be looked up through `CDPATH` when the environment sets one.
fn entered(target: &str, from: Option<PathBuf>, context: PathContext<'_>) -> Option<PathBuf> {
    let target = literal_path(target)?;
    let path = if let Some(rest) = target.strip_prefix("~/") {
        PathBuf::from(context.home_dir?).join(rest)
    } else if target.starts_with('/') {
        PathBuf::from(&target)
    } else {
        let dotted = target.starts_with("./") || target.starts_with("../");
        if !dotted && !context.cdpath_unset {
            return None;
        }
        from?.join(&target)
    };
    // The shell drops `..` from the path it was given, not from the one its
    // links lead to. Where the two differ the directory is not settled.
    let mut spelled = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                spelled.pop();
            }
            part => spelled.push(part),
        }
    }
    let settled = std::fs::canonicalize(&path).ok()? == std::fs::canonicalize(&spelled).ok()?;
    // A directory that cannot be searched is found but not entered.
    (settled && spelled.is_dir() && std::fs::metadata(spelled.join(".")).is_ok()).then_some(spelled)
}

/// The path a word spells, when nothing in it but a leading `~/` expands. A
/// quoted `~` is a plain character, so `'~/app'` is not under the home folder.
fn literal_path(word: &str) -> Option<String> {
    let (home, rest) = match word.strip_prefix("~/") {
        Some(rest) => ("~/", rest),
        None => ("", word),
    };
    let (spelled, expanded) = shell_word(rest)?;
    let quoted_home = home.is_empty() && spelled.starts_with('~');
    (!expanded && !quoted_home && !spelled.is_empty() && !spelled.starts_with(['-', '+']))
        .then(|| format!("{home}{spelled}"))
}

#[cfg(test)]
#[path = "native_command_unmodeled_listed_script_tests.rs"]
mod tests;
