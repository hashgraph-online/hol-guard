//! The directory a list enters before it launches anything, and a launch in
//! it that names its script file.
//!
//! `cd app && for n in 1 2; do python3 tool.py $n; done > out.txt` runs the
//! script `python3 tool.py 1` runs from `app`. On its own that launch reaches
//! review, and so does the same list without the redirect. With it the
//! launches had no segments, so the script looked like one nobody opened and
//! the command blocked outright with no approval left to give it.

use super::inline_sources::shell_word;
use super::{file_name, loadable, split_unquoted, writes_a_named_file, written_files};
use crate::pretool::PathContext;
use std::path::{Component, Path, PathBuf};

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
    start: Option<&str>,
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
    let path = literal_path(script)?;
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
    let heredoc = text.contains("<<");
    let replaceable = commands
        .iter()
        .any(|peer| !launches(peer, launch) && !leaves_files_alone(peer, heredoc))
        || !writes_plain_output(text, commands, &path, start, context)
        || is_fed_input(text, &script);
    Some(ListedScript {
        unread: sources.is_none() || replaceable,
        sources: sources.unwrap_or_default(),
    })
}

/// Whether the script can be handed input this text does not hold: a file, a
/// heredoc or another command's output, given to it or to a loop around it.
/// What a script does with its input is not in its source.
fn is_fed_input(text: &str, script: &str) -> bool {
    let reads = split_unquoted(text, |character| character == '<');
    let ends = |character| matches!(character, ';' | '&' | '|' | '\n');
    let (Some(reads), Some(pieces)) = (reads, split_unquoted(text, ends)) else {
        return true;
    };
    reads.len() > 1
        || pieces.iter().any(|piece| {
            let before = text[..piece.as_ptr() as usize - text.as_ptr() as usize].trim_end();
            let piped = before.ends_with('|') && !before.ends_with("||") || before.ends_with("|&");
            // The whole body of a loop or a group reads what is piped to it.
            let first = piece.split_whitespace().next().unwrap_or_default();
            piped
                && (piece.contains(script)
                    || first.starts_with(['(', '{', '#'])
                    || matches!(
                        first,
                        "for" | "while" | "until" | "if" | "case" | "select" | "!" | "time"
                    ))
        })
}

/// Whether every redirect of the list writes plain output such as `out.txt`,
/// to a file that is neither a link nor the one `script` leads to. A link
/// named `out.txt` can lead to the script or to a module it loads, which the
/// names do not show. `start` is the directory the list starts in and
/// `context.cwd` the one it enters: a redirect before the `cd` writes to the
/// first, one after it to the second.
fn writes_plain_output(
    text: &str,
    commands: &[&str],
    script: &str,
    start: Option<&str>,
    context: PathContext<'_>,
) -> bool {
    let Some(targets) = written_files(text) else {
        return false;
    };
    // Between two `cd`s a relative name leads somewhere else again.
    let moves = commands
        .iter()
        .filter(|command| super::inline_sources::changes_directory(command))
        .count();
    let settled = moves < 2
        || text
            .rfind("cd")
            .is_some_and(|last| !text[..last].contains('>'));
    let runs = context
        .cwd
        .and_then(|cwd| std::fs::canonicalize(located(script, Path::new(cwd), context)?).ok());
    targets.iter().all(|target| {
        let Some(target) = literal_path(target) else {
            return false;
        };
        let rooted = target.starts_with(['/', '~']);
        loadable::inert_output(&file_name(&target))
            && (rooted || settled)
            && [start, context.cwd].into_iter().all(|from| {
                from.and_then(|from| located(&target, Path::new(from), context))
                    .is_some_and(|path| {
                        !is_a_link(&path)
                            && (runs.is_none() || std::fs::canonicalize(&path).ok() != runs)
                    })
            })
    })
}

/// Where a literal path leads from `from`, when the shell expands `~/` to the
/// home folder this scan knows.
fn located(path: &str, from: &Path, context: PathContext<'_>) -> Option<PathBuf> {
    match path.strip_prefix("~/") {
        Some(_) if !context.shell_home_matches => None,
        Some(rest) => Some(PathBuf::from(context.home_dir?).join(rest)),
        None => Some(from.join(path)),
    }
}

/// Whether this existing target cannot be proved to be an unshared regular
/// file. A missing output is not a link; any other uncertainty keeps the
/// launch's startup unproven.
pub(in super::super) fn is_a_link(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(found) => !found.is_file() || !crate::node_build_output::single_link_file(path, &found),
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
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
fn leaves_files_alone(peer: &str, heredoc: bool) -> bool {
    // A substitution inside quotes stays part of the command that holds it.
    if peer.contains("$(")
        || peer.contains('`')
        || expansion_assigns(peer, heredoc)
        || chooses_a_program(peer)
    {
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

/// Whether an expansion the shell performs may assign (`${NAME:=value}`). One
/// in single quotes or after a backslash is plain text. In a heredoc or
/// beside `$'...'`, where quotes follow other rules, any spelling counts.
fn expansion_assigns(peer: &str, heredoc: bool) -> bool {
    let other_rules = heredoc || peer.contains("$'");
    let (mut single, mut double, mut escaped) = (false, false, false);
    for (at, character) in peer.char_indices() {
        let plain = single || escaped;
        let assigns = character == '$'
            && peer[at..].starts_with("${")
            && peer[at..].split('}').next().unwrap_or("").contains('=');
        if assigns && (other_rules || !plain) {
            return true;
        }
        match character {
            '\\' if !plain => {
                escaped = true;
                continue;
            }
            '\'' if !double && !escaped => single = !single,
            '"' if !plain => double = !double,
            _ => {}
        }
        escaped = false;
    }
    false
}

/// Whether a builtin that fills a variable by name (`read PATH`,
/// `for PATH in ./bin`, `printf -v PATH`) could change which program a later
/// name runs or what it loads. Every variable that does is spelled in
/// capitals, apart from the lists zsh ties to them.
pub(crate) fn chooses_a_program(peer: &str) -> bool {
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
    // Only the word that runs counts: `echo read PATH` prints its operands.
    let Some(builtin) = super::inline_sources::run_word(peer)
        .filter(|word| matches!(*word, "read" | "for" | "printf" | "wait" | "set"))
    else {
        return false;
    };
    let Some(at) = words.iter().position(|word| *word == builtin) else {
        return true;
    };
    let given = &words[at + 1..];
    match builtin {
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
        // The first word that is no option is the format, and `printf`
        // prints every word after it.
        // A format built by an expansion can turn out to be the option.
        "printf" => given
            .first()
            .is_some_and(|word| names_a_variable(word) || may_expand_to_an_option(word)),
        _ => given.iter().any(|word| names_a_variable(word)),
    }
}

/// Whether an expansion supplies the start of the word, or the letter after
/// its dash. `'cost: $%s'` starts with its own text and is only a format.
fn may_expand_to_an_option(word: &str) -> bool {
    if word.starts_with("'$") || word.starts_with("'`") {
        return false;
    }
    // An unquoted brace or glob can also become `-v`.
    let grows = |character| matches!(character, '{' | '*' | '?' | '[');
    if split_unquoted(word, grows).is_none_or(|parts| parts.len() > 1) {
        return true;
    }
    let bare = word.replace(['\'', '"', '\\'], "");
    let rest = bare.strip_prefix('-').unwrap_or(&bare);
    rest.starts_with('`') || rest.starts_with('$') && !rest.starts_with("$%")
}

/// Whether a word is `printf -v` or `wait -p`, alone or attached, once the
/// shell has removed its quotes: `-''v` and `-\v` are both `-v`.
fn names_a_variable(word: &str) -> bool {
    let word = word.replace(['\'', '"', '\\'], "");
    word.starts_with("-v") || word.starts_with("-p")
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
pub(crate) fn entered_first(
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
    let path = if target.starts_with(['~', '/']) {
        located(&target, Path::new("/"), context)?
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
