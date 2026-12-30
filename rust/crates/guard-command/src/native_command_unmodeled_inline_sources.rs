//! Read literal inline interpreter programs and syntax-only Node commands in lists.

use super::{listed_script, prefix, quoted_operand, split_unquoted};
use crate::pretool::PathContext;

/// What a list of interpreter launches hands the owner scan.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ListedSources {
    /// The inline program of each launch that carries one.
    pub programs: Vec<String>,
    /// A syntax check ran where an exported loader or npm variable could make
    /// Node load a module before it parses the file. Whatever that module
    /// starts is not in this text, so a program the user turned off cannot be
    /// ruled out as one it launches.
    pub startup_unproven: bool,
}

/// The inline program of every interpreter launch in a list or a loop, read
/// as each launch is read standing alone, or `None` when one of them is not
/// an inline program this scan reads.
///
/// `for f in a b; do [ -f "$f" ] && node -e '...' "$f"; done` runs the program
/// spelled between the quotes once per name. On its own, `node -e '...' "$f"`
/// is read and routed, but inside the loop the launch had no segments, so it
/// looked like an interpreter running a file nobody read and blocked outright.
/// A launch that hands its program to a shell is still refused, and so is any
/// text that sources a file.
///
/// `text` is the whole command with its redirects, when the caller lets a
/// launch name its script file and the list start by entering a directory.
/// Every launch is then read from the directory entered. Without it, both are
/// refused, since either moves what the launch runs out of the text.
pub(crate) fn listed_inline_sources(
    shell: &str,
    text: Option<&str>,
    sources_files: bool,
    context: PathContext<'_>,
) -> Option<ListedSources> {
    let commands = commands(shell)?;
    let mut moves = commands.iter().filter(|command| changes_directory(command));
    if sources_files || moves.any(|command| text.is_none() || !enters_directory(command)) {
        return None;
    }
    // A directory the text does not settle leaves every launch after it
    // readable only in part, which is what an unproven startup says.
    let directory = listed_script::entered_first(shell, &commands, context);
    let start = context.cwd;
    let context = PathContext {
        cwd: directory
            .as_ref()
            .and_then(|path| path.as_deref())
            .or(context.cwd),
        ..context
    };
    let mut sources = Vec::new();
    let mut checked = false;
    let mut scripts = false;
    let mut handed_text = false;
    let mut startup_unproven = directory.is_none();
    let mut unproved_peer = false;
    for &launch in &commands {
        // `bash -n setup.sh` runs nothing, so it supplies no program.
        let parses = prefix::only_checks_syntax(launch, shell);
        // The same words after `hash -p ./tool bash` start `./tool`.
        if !parses && prefix::only_checks_syntax(launch, launch) {
            return None;
        }
        if parses || !prefix::interpreter_launch_reads_a_file(launch, false) {
            unproved_peer |= !parses && !syntax_check_peer(launch);
            continue;
        }
        // `timeout 60 bash run.sh "$n"` runs what `bash run.sh "$n"` runs.
        let launch =
            crate::native_command_controls::behind_launcher_prefix(launch).unwrap_or(launch);
        // Only text is handed to this program, so nothing it names was left
        // unread here. What it does with the text is not shown either.
        if quoted_operand::only_quoted_operands_name_an_interpreter(launch) {
            handed_text = true;
            startup_unproven = true;
            continue;
        }
        if inline_source_expands(launch) {
            return None;
        }
        // `node --check app.js` parses the file and runs none of it, so the
        // file names no program the launch starts.
        //
        // An exported loader or npm variable (`LD_LIBRARY_PATH`,
        // `NODE_OPTIONS`, `npm_config_*`) can make Node load a module first,
        // which is why `npm_config_inert` is false then. That only means this
        // text cannot prove the launch inert, not that it cannot be read:
        // the check names no program of its own either way, so the floor
        // starts at review and the user decides. Refusing here ended in an
        // evaluation failure with no approval to give, for any shell profile
        // that exports a loader path. What such a module starts is not in
        // the text, though, so the caller is told, and a program the user
        // turned off still blocks the command, as it blocks anything that
        // might start it. A preload the text
        // spells out (`--require`, `--import`) is not this shape and is
        // still refused below, as is any command beside the check that is
        // not a known listing or Git peer.
        if node_syntax_check(launch) {
            checked = true;
            startup_unproven |= !context.npm_config_inert;
            continue;
        }
        let request = serde_json::from_value(serde_json::json!({ "command": launch })).ok()?;
        let model = crate::parse_command(&request).ok()?;
        if let Some(programs) = crate::pretool::sole_program_sources(&model, context) {
            sources.extend(programs);
            continue;
        }
        if listed_script::has_a_background_job(shell) {
            return None;
        }
        let script = listed_script::listed_script(launch, &commands, text?, start, context)?;
        scripts = true;
        startup_unproven |= script.unread;
        sources.extend(script.sources);
    }
    if checked && unproved_peer {
        return None;
    }
    (checked || scripts || handed_text || !sources.is_empty()).then_some(ListedSources {
        programs: sources,
        startup_unproven,
    })
}

/// Every command of the text, past the reserved words in front of it.
pub(crate) fn commands(shell: &str) -> Option<Vec<&str>> {
    let ends = |c| matches!(c, ';' | '&' | '|' | '(' | ')' | '{' | '}' | '\n' | '`');
    let pieces = split_unquoted(shell, ends)?;
    Some(pieces.into_iter().filter_map(past_reserved_words).collect())
}

/// A syntax check supplies no program source. It cannot vouch for other
/// commands in the list. Only known listing/report and Git peers qualify;
/// the owner checks still judge those programs separately.
fn syntax_check_peer(command: &str) -> bool {
    let first = command.split_whitespace().next().unwrap_or("");
    matches!(
        first,
        "for"
            | "in"
            | "done"
            | "fi"
            | "echo"
            | "printf"
            | "test"
            | "["
            | "true"
            | "false"
            | "git"
            | "find"
            | "ls"
            | "sort"
            | "uniq"
            | "head"
            | "tail"
            | "wc"
            | "pwd"
            | "basename"
            | "dirname"
    )
}

/// Read the full raw shell operand, rather than a whitespace-split prefix.
/// Shell expansions in the executable source must not be replaced by the
/// decoded text that the interpreter model reads.
///
/// An unexpanded `--` ends the interpreter's own flags: what follows goes to
/// the program as arguments, so `node -e '...' -- -p` passes `-p` along
/// rather than naming a second inline source. `deno eval` takes its program
/// as an operand, not behind a flag, so that operand is read too.
fn inline_source_expands(launch: &str) -> bool {
    let Some(words) = split_unquoted(launch, char::is_whitespace) else {
        return true;
    };
    let mut words = words.into_iter().filter(|word| !word.is_empty()).peekable();
    // The launch executable: the first word past assignments and the shell
    // prefixes that only run the word after them. Only that word's own
    // subcommand and options are the interpreter's, so a later argument that
    // happens to be spelled `deno` is just text.
    let name = loop {
        let Some(raw) = words.next() else {
            return false;
        };
        let Some((word, expanded)) = shell_word(raw) else {
            return true;
        };
        if sets_a_variable(&word)
            || matches!(
                word.as_str(),
                "builtin" | "command" | "time" | "nohup" | "exec" | "env"
            )
        {
            continue;
        }
        if expanded {
            return true;
        }
        break executable_name(&word);
    };
    if name == "deno" {
        // An expanded subcommand could be `eval` too.
        match words.peek().copied().map(shell_word) {
            Some(None) | Some(Some((_, true))) => return true,
            Some(Some((subcommand, false))) if subcommand == "eval" => {
                words.next();
                return deno_eval_program_expands(&mut words);
            }
            _ => {}
        }
    }
    // A word that is the value of an option such as `python3 -X`, whatever
    // it is spelled, even `--`, is not a flag and ends nothing.
    let mut value_pending = false;
    while let Some(raw) = words.next() {
        let Some((word, expanded)) = shell_word(raw) else {
            return true;
        };
        if value_pending {
            value_pending = false;
            if expanded {
                return true;
            }
            continue;
        }
        if word == "--" && !expanded {
            return false;
        }
        if let Some((flag, _)) = word.split_once('=') {
            if matches!(flag, "--eval" | "--print") && expanded {
                return true;
            }
        }
        let inline_flag = matches!(
            word.as_str(),
            "-e" | "-c" | "-p" | "-E" | "--eval" | "--print"
        ) || (word.starts_with('-')
            && !word.starts_with("--")
            && word.ends_with(['e', 'c', 'p', 'E'])
            && word.len() <= 4);
        if inline_flag {
            let Some((source, expanded)) = words.next().and_then(shell_word) else {
                return true;
            };
            if expanded || source.contains("guard_substituted_output") {
                return true;
            }
        }
        if word.starts_with('-') && expanded {
            return true;
        }
        value_pending = crate::pretool::interpreter_option_takes_value(&name, &word);
    }
    false
}

fn executable_name(word: &str) -> String {
    let name = word.rsplit('/').next().unwrap_or(word);
    name.strip_suffix(".exe").unwrap_or(name).to_owned()
}

/// Whether the program `deno eval` runs, the first operand past its options,
/// can expand. The words after the program are its arguments, so an expansion
/// there is not the program's text. Options are read the way the launch
/// reader reads them, so both find the same operand.
fn deno_eval_program_expands<'a>(words: &mut impl Iterator<Item = &'a str>) -> bool {
    while let Some(raw) = words.next() {
        let Some((word, expanded)) = shell_word(raw) else {
            return true;
        };
        if !word.starts_with('-') {
            return expanded || word.contains("guard_substituted_output");
        }
        if expanded {
            return true;
        }
        if crate::pretool::deno_eval_takes_value(&word) {
            let Some((_, value_expands)) = words.next().and_then(shell_word) else {
                return true;
            };
            if value_expands {
                return true;
            }
        }
    }
    false
}

/// The spelling and whether a shell word can expand into different text.
/// Single quotes are literal only outside double quotes. Refuse escaped
/// line continuations and ambiguous ANSI-C or locale quoting.
pub(crate) fn shell_word(raw: &str) -> Option<(String, bool)> {
    let mut word = String::new();
    let mut quote = None;
    let mut expanded = false;
    let mut chars = raw.chars().peekable();
    while let Some(character) = chars.next() {
        match (quote, character) {
            (Some(open), close) if open == close => quote = None,
            (Some('\''), _) => word.push(character),
            (_, '\\') => {
                let next = chars.next()?;
                if matches!(next, '\n' | '\r') {
                    return None;
                }
                if quote == Some('"') && !matches!(next, '$' | '`' | '"' | '\\') {
                    word.push('\\');
                }
                word.push(next);
            }
            (None, '\'' | '"') => quote = Some(character),
            (_, '$' | '`') => {
                if character == '$' && matches!(chars.peek(), Some('\'' | '"')) {
                    return None;
                }
                expanded = true;
                word.push(character);
            }
            (None, '*' | '?' | '[' | ']' | '{' | '}' | '~') => {
                expanded = true;
                word.push(character);
            }
            _ => word.push(character),
        }
    }
    quote.is_none().then_some((word, expanded))
}

/// Whether `launch` is exactly `node --check <file>` (or `-c`): Node parses
/// the file and exits without running it. Any other word, such as a
/// `--require` or `--import` that loads a module before the check, an
/// assignment, a quote or an expansion, refuses the shape.
fn node_syntax_check(launch: &str) -> bool {
    let words: Vec<&str> = launch.split_whitespace().collect();
    let [program, flag, file] = words.as_slice() else {
        return false;
    };
    *program == "node"
        && matches!(*flag, "--check" | "-c")
        && !file.starts_with('-')
        && file
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "._/-+@".contains(character))
}

/// The command a list or loop piece runs, past the reserved words that only
/// say when it runs.
pub(in super::super) fn past_reserved_words(piece: &str) -> Option<&str> {
    let mut rest = piece.trim_start();
    loop {
        let (word, tail) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        if !matches!(
            word,
            "do" | "then" | "else" | "if" | "elif" | "while" | "until" | "!"
        ) {
            break;
        }
        rest = tail.trim_start();
    }
    let rest = rest.trim_end();
    (!rest.is_empty()).then_some(rest)
}

/// Whether the command, past the variables it sets and the shell prefixes
/// that run the word after them (`builtin cd`, `command cd`, `time cd`), is
/// one that moves the shell to another directory, a word that hands its
/// arguments back to the shell, or a word that could expand to either.
pub(crate) fn changes_directory(command: &str) -> bool {
    enters_directory(command)
        || run_word(command).is_none_or(|word| {
            matches!(
                word.trim_matches(['\'', '"']),
                "eval" | "source" | "." | "trap" | "alias"
            ) || word.contains(['$', '\\', '\'', '"'])
        })
}

/// Whether the command is a plain `cd`, `pushd` or `popd`: it moves the
/// shell and runs nothing.
fn enters_directory(command: &str) -> bool {
    run_word(command).is_some_and(|word| matches!(word, "cd" | "pushd" | "popd"))
}

/// The word the shell runs, past the variables the command sets and the
/// prefixes that run the word after them. Empty when the command only sets
/// variables, `None` when its words cannot be split.
pub(crate) fn run_word(command: &str) -> Option<&str> {
    let mut prefixed = false;
    let word = split_unquoted(command, char::is_whitespace)?
        .into_iter()
        .filter(|word| !word.is_empty())
        .find(|word| {
            if sets_a_variable(word) {
                return false;
            }
            if matches!(*word, "builtin" | "command" | "time" | "nohup" | "exec") {
                prefixed = true;
                return false;
            }
            !(prefixed && word.starts_with('-'))
        });
    Some(word.unwrap_or_default())
}

pub(crate) fn sets_a_variable(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        name.chars()
            .next()
            .is_some_and(|first| !first.is_ascii_digit())
            && name
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_operands_are_checked_as_complete_shell_words() {
        for launch in [
            "node -e \"console.log(1); $PAYLOAD\"",
            "node -e \"'$PAYLOAD'\"",
            "node --eval=\"$PAYLOAD\"",
            "node --print=\"$PAYLOAD\"",
            "node -e \"$PAYLOAD\" -- -p",
            "deno eval \"$PAYLOAD\" \"$p\"",
            "deno eval --config cfg.json \"$PAYLOAD\"",
            "deno eval --ext=js 'console.log(1); '$PAYLOAD",
            "/usr/bin/deno eval \"$PAYLOAD\"",
            "deno $SUB 'console.log(1)'",
            "python3 -X -- -c \"$PAYLOAD\"",
            "python3 -W -- -c \"$PAYLOAD\"",
            "node --require -- -e \"$PAYLOAD\"",
            "command deno eval \"$PAYLOAD\"",
            "node --title -- -e \"$PAYLOAD\"",
            "env deno eval \"$PAYLOAD\"",
            "NO_COLOR=1 deno eval \"$PAYLOAD\"",
        ] {
            assert!(inline_source_expands(launch), "{launch}");
        }
        for launch in [
            "node -e 'console.log($value)'",
            "node --eval='console.log(1)'",
            "node -e \"console.log(1); console.log(2)\"",
            "node -e 'console.log(process.argv)' -- -p",
            "node -e 'console.log(process.argv)' -- \"$p\"",
            "deno eval 'console.log(1)' \"$p\"",
            "deno eval --config cfg.json 'console.log(1)' \"$p\" -p",
            "deno eval --ext=js 'console.log(1)'",
            "node -e '1' deno \"$f\"",
            "node -e '1' deno eval \"$f\"",
            "python3 -X dev -c 'print(1)' \"$f\"",
            "python3 -X -- -c 'print(1)'",
            "python3 -c 'print(1)' -- -c \"$f\"",
        ] {
            assert!(!inline_source_expands(launch), "{launch}");
        }
    }

    #[test]
    fn syntax_check_supplies_no_source_and_needs_known_peers() {
        let syntax = "node --check src/main.js";
        // Whether the environment is provably inert changes nothing here: the
        // check names no program either way, and the floor reviews the text.
        for npm_config_inert in [true, false] {
            let context = PathContext {
                npm_config_inert,
                ..Default::default()
            };
            let expected = Some(ListedSources {
                programs: Vec::new(),
                startup_unproven: !npm_config_inert,
            });
            assert_eq!(
                listed_inline_sources(syntax, None, false, context),
                expected
            );
            assert_eq!(
                listed_inline_sources("node --check src/main.js; git add -A", None, false, context),
                expected
            );
            for refused in [
                "node --check src/main.js; rm -rf example",
                "node --check src/main.js; trap 'echo example' EXIT",
                "node --require ./hook.js --check src/main.js",
                "node --import ./hook.mjs --check src/main.js",
                "node --check \"$file\"",
            ] {
                assert!(
                    listed_inline_sources(refused, None, false, context).is_none(),
                    "{refused}"
                );
            }
            assert!(listed_inline_sources(syntax, None, true, context).is_none());
        }
    }
}
