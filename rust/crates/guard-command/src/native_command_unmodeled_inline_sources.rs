//! Read literal inline interpreter programs and syntax-only Node commands in lists.

use super::{prefix, split_unquoted};
use crate::pretool::PathContext;

/// The inline program of every interpreter launch in a list or a loop, read
/// as each launch is read standing alone, or `None` when one of them is not
/// an inline program this scan reads.
///
/// `for f in a b; do [ -f "$f" ] && node -e '...' "$f"; done` runs the program
/// spelled between the quotes once per name. On its own, `node -e '...' "$f"`
/// is read and routed, but inside the loop the launch had no segments, so it
/// looked like an interpreter running a file nobody read and blocked outright.
/// A launch that names a script file, carries an environment of its own or
/// hands its program to a shell is still refused. So is any text that changes
/// directory or sources a file, since either moves where the program's
/// imports resolve from.
pub(in crate::native_command_unmodeled) fn listed_inline_sources(
    shell: &str,
    sources_files: bool,
    context: PathContext<'_>,
) -> Option<Vec<String>> {
    let commands: Vec<&str> = split_unquoted(shell, |character| {
        matches!(
            character,
            ';' | '&' | '|' | '(' | ')' | '{' | '}' | '\n' | '`'
        )
    })?
    .into_iter()
    .filter_map(past_reserved_words)
    .collect();
    if sources_files || commands.iter().any(|command| changes_directory(command)) {
        return None;
    }
    let mut sources = Vec::new();
    let mut checked = false;
    for launch in commands {
        if !prefix::interpreter_launch_reads_a_file(launch, false) {
            continue;
        }
        // `node --check app.js` parses the file and runs none of it, so the
        // file names no program the launch starts.
        if node_syntax_check(launch) {
            checked = true;
            continue;
        }
        let request = serde_json::from_value(serde_json::json!({ "command": launch })).ok()?;
        let model = crate::parse_command(&request).ok()?;
        sources.extend(crate::pretool::sole_program_sources(&model, context)?);
    }
    (checked || !sources.is_empty()).then_some(sources)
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
fn past_reserved_words(piece: &str) -> Option<&str> {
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
fn changes_directory(command: &str) -> bool {
    let Some(words) = split_unquoted(command, char::is_whitespace) else {
        return true;
    };
    let mut prefixed = false;
    words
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
        })
        .is_some_and(|word| {
            matches!(
                word.trim_matches(['\'', '"']),
                "cd" | "pushd" | "popd" | "eval" | "source" | "."
            ) || word.contains(['$', '\\', '\'', '"'])
        })
}

fn sets_a_variable(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        name.chars()
            .next()
            .is_some_and(|first| !first.is_ascii_digit())
            && name
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_')
    })
}
