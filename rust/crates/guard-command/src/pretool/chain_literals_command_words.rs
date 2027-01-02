//! A variable that holds a program together with its leading options.
//!
//! `K="kubectl -n web"; ${=K} get pods` runs `kubectl -n web get pods`, and
//! agents open long read-only sessions that way. Only a one-word value was
//! written in place, so each step stayed opaque. Here every use is written out
//! and the setting dropped, so each step is judged on the words it runs.
//!
//! Only zsh's `${=K}` is read: it always splits, and bash refuses it and runs
//! nothing. A plain `$K` stays opaque, because zsh keeps it whole and would
//! run a program whose name holds the spaces.
//!
//! The name must be set once, in a step that always runs, and every other
//! mention must be a whole command word after it. Anything else returns `None`.

use super::lex::{identifier, items, names_variable, tokenize, Token};
use super::pwd::{exports_plainly, may_steer};
use super::{listed, shell_variable, start, unused, KEYWORDS, PRECOMMANDS, STATE_COMMANDS};

const MAX_VALUE_CHARS: usize = 512;
/// Words that may stand before the command word of a step.
const LEADING_KEYWORDS: &str = "! do then else elif if while until";

/// The command with each use of a multi-word program setting written out.
pub(super) fn project(command: &str) -> Option<String> {
    if !command.is_ascii()
        || command.len() > super::MAX_COMMAND_CHARS
        || command
            .bytes()
            .any(|b| b.is_ascii_control() && !matches!(b, b'\t' | b'\n'))
        || names_variable(command, |name| name == "IFS" || name == "HOME")
    {
        return None;
    }
    let chars: Vec<char> = command.chars().collect();
    // The lexer does not read `${=NAME}`; a stand-in of the same width is.
    let readable: Vec<char> = command.replace("${=", "${_").chars().collect();
    let list = items(&tokenize(&readable)?)?;
    let text = |(from, to): (usize, usize)| chars[from..to].iter().collect::<String>();
    let position = list.iter().position(|(stages, _)| {
        matches!(stages.as_slice(), [words] if matches!(words.as_slice(), [word] if setting(&text(*word)).is_some()))
    })?;
    // Only a step that always runs sets the name for what follows: nothing
    // ahead of it may open a branch or join it with `&&`.
    if position > 0 && list[position - 1].1 != Token::Sequence
        || list[..position]
            .iter()
            .any(|(stages, _)| listed(KEYWORDS, &text(stages[0][0])))
    {
        return None;
    }
    // The setting leaves status 0, so a later read of the status would see an
    // earlier step's once the setting is dropped.
    if position > 0 && reads_status(command) {
        return None;
    }
    let (name, value) = setting(&text(list[position].0[0][0]))?;
    let mut edits = vec![(
        list[position].0[0][0].0,
        list.get(position + 1)?.0[0][0].0,
        String::new(),
    )];
    let mut used = false;
    for (at, (stages, _)) in list.iter().enumerate() {
        if at == position {
            continue;
        }
        for (index, stage) in stages.iter().enumerate() {
            let mut words: Vec<String> = stage.iter().map(|&word| text(word)).collect();
            let skip = match index {
                0 => words
                    .iter()
                    .take_while(|word| listed(LEADING_KEYWORDS, word))
                    .count(),
                _ => 0,
            };
            let header = index == 0 && words[0] == "for";
            let closer = index == 0 && matches!(words[0].as_str(), "done" | "fi");
            if at > position
                && !header
                && !closer
                && words.get(skip).is_some_and(|word| splits(word, &name))
            {
                let (from, to) = stage[skip];
                edits.push((from, to, value.clone()));
                words[skip] = String::new();
                used = true;
            }
            if words
                .iter()
                .any(|word| unused::mentions(word, &name) || word.contains(&format!("${{={name}")))
            {
                return None;
            }
            if header || closer || words.get(skip).is_some_and(String::is_empty) {
                continue;
            }
            if may_steer(stage, skip, &readable) && !exports_plainly(stage, &readable, &name) {
                return None;
            }
        }
    }
    if !used {
        return None;
    }
    edits.sort_unstable_by_key(|edit| edit.0);
    let mut out = String::with_capacity(command.len());
    let mut cursor = 0;
    for (from, to, written) in edits {
        out.extend(&chars[cursor..from]);
        out.push_str(&written);
        cursor = to;
    }
    out.extend(&chars[cursor..]);
    (out.len() <= super::MAX_COMMAND_CHARS).then_some(out)
}

/// Whether any expansion may read the last exit status: `$?`, `$status` or a
/// pipeline's list, in braces or behind a flag, or any arithmetic.
fn reads_status(command: &str) -> bool {
    command.match_indices('$').any(|(at, _)| {
        let rest = &command[at + 1..];
        let rest = rest.strip_prefix('{').unwrap_or(rest);
        let flagged = rest
            .strip_prefix('(')
            .and_then(|flags| flags.split_once(')'));
        let rest = flagged.map_or(rest, |(_, rest)| rest);
        let rest = rest.trim_start_matches(['=', '#', '^', '~', '!', '+']);
        command[at..].starts_with("$((")
            || command[at..].starts_with("$[")
            || rest.starts_with('?')
            || ["status", "pipestatus", "PIPESTATUS"].iter().any(|name| {
                rest.strip_prefix(name).is_some_and(|after| {
                    !after.starts_with(|c: char| c == '_' || c.is_ascii_alphanumeric())
                })
            })
    })
}

/// `NAME="PROGRAM WORD..."`: an ordinary name and two or more plain words the
/// shell would read back as the same words.
fn setting(word: &str) -> Option<(String, String)> {
    let (name, quoted) = word.split_once('=')?;
    let value = match quoted.as_bytes() {
        [b'"', .., b'"'] => &quoted[1..quoted.len() - 1],
        [b'\'', .., b'\''] if !quoted.contains('$') => &quoted[1..quoted.len() - 1],
        _ => return None,
    };
    let (program, rest) = value.split_once(' ')?;
    let base = program.rsplit('/').next()?;
    (identifier(name)
        && shell_variable::ordinary_shell_variable(name)
        && value.len() <= MAX_VALUE_CHARS
        && !program.is_empty()
        && start::literal(program)
        && ![KEYWORDS, PRECOMMANDS, STATE_COMMANDS]
            .iter()
            .any(|list| listed(list, base))
        && rest.split(' ').all(plain_word))
    .then(|| (name.to_owned(), value.to_owned()))
}

/// A word that reads the same inside the setting and written in place: plain
/// text, an option with a plain `=value`, or a path below `$HOME`.
fn plain_word(word: &str) -> bool {
    let (option, value) = match word.split_once('=') {
        Some((option, value)) if option.starts_with('-') => (option, value),
        Some(_) => return false,
        None => ("", word),
    };
    let value = value
        .strip_prefix("$HOME/")
        .or_else(|| value.strip_prefix("${HOME}/"))
        .unwrap_or(value);
    !value.is_empty() && start::literal(option) && start::literal(value)
}

/// Whether `word` is exactly `${=NAME}`, which zsh splits into words.
fn splits(word: &str, name: &str) -> bool {
    word.strip_prefix("${=")
        .and_then(|rest| rest.strip_suffix('}'))
        == Some(name)
}
