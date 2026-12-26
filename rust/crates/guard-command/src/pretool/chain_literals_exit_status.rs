//! A saved exit status, `status=$?`, and the one place its value is judged.
//!
//! Agents keep a test run's status to report it after printing the log:
//! `pytest > out.log 2>&1; status=$?; tail out.log; exit $status`. The name
//! then holds a number from 0 to 255 that this pass cannot know. It is read as
//! `0` only where every possible number is judged the same way: as the sole
//! argument of `exit` or `return`, in text `echo` or `printf` only prints, and
//! as a number `[` or `test` compares. Anywhere else (`cat "$rc"`,
//! `head -$rc`, `logs/$rc`) another number could name another file or option,
//! so the use stays unresolved. `${PIPESTATUS[0]}`, the status of one stage of
//! the last pipeline, is the same kind of number.

use super::{substitute_word, Binding, ReplacementBudget};
use std::collections::HashMap;

/// The value [`super::assignment_in`] reports for `NAME=$?`.
pub(super) const EXIT_STATUS: &str = "$?";

/// What a command does with the words it is given.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Receives {
    /// Anything: a status stays unresolved.
    Anything,
    /// A number, in a word that holds nothing else.
    Number,
    /// Text it prints and does nothing else with.
    Text,
}

/// Whether the raw right-hand side of an assignment expands to the exit
/// status: `$?` or `${PIPESTATUS[0]}`, bare or double-quoted. Single quotes
/// keep `$?` literal text, and `${?}` is not read as one expansion by this
/// pass's lexer, so neither counts.
pub(super) fn saved(raw: &[char]) -> bool {
    let raw = unquoted(raw);
    raw == ['$', '?'] || stage_status(raw) == Some(raw.len())
}

fn unquoted(word: &[char]) -> &[char] {
    match word {
        ['"', inner @ .., '"'] => inner,
        _ => word,
    }
}

/// The length of the `${PIPESTATUS[0]}` that opens `rest`, when the shell
/// that runs the text reads that array. Another stage's entry or zsh's
/// `pipestatus` is not read as the status, the same rule the workspace
/// sandbox applies.
pub(super) fn stage_status(rest: &[char]) -> Option<usize> {
    let after_dollar = rest.strip_prefix(&['$'])?;
    crate::pretool::workspace_contained::first_stage_status(after_dollar).map(|length| length + 1)
}

/// What the command `words` spells (without its prefix settings) does with
/// the word at `offset`. `alone` says no pipe reads what it prints.
pub(super) fn receives(
    chars: &[char],
    words: &[(usize, usize)],
    offset: usize,
    alone: bool,
    bindings: &HashMap<String, Binding>,
    budget: &ReplacementBudget,
) -> Receives {
    let text = |at: usize| -> String {
        words.get(at).map_or_else(String::new, |&(start, end)| {
            chars[start..end].iter().collect()
        })
    };
    let word = text(offset);
    match text(0).as_str() {
        "exit" | "return" if offset == 1 && words.len() == 2 => Receives::Number,
        "[" | "test" if offset > 0 && (1..words.len()).all(|at| compared(&text(at))) => {
            Receives::Number
        }
        command @ ("echo" | "printf")
            if offset > 0
                && alone
                && (1..words.len()).all(|at| !redirects(&text(at)))
                && !word.contains("$(")
                && !word.contains('`')
                && (command == "echo" || prints_only(chars, &words[1..], bindings, budget)) =>
        {
            Receives::Text
        }
        _ => Receives::Anything,
    }
}

/// Whether `name` holds a saved exit status in text a command only prints.
pub(super) fn text_status(
    receives: Receives,
    bindings: &HashMap<String, Binding>,
    name: &str,
) -> bool {
    receives == Receives::Text && bindings.get(name).is_some_and(|bound| bound.exit_status)
}

/// Whether the word at `start` is an operand `echo` or `printf` prints, which
/// sets no variable however it is spelled (`echo rc=$rc`).
pub(super) fn printed(chars: &[char], stage: &[(usize, usize)], start: usize) -> bool {
    let mut words = stage
        .iter()
        .skip_while(|&&(from, to)| super::assignment(&chars[from..to]).is_some());
    words.next().is_some_and(|&(from, to)| {
        start >= to
            && matches!(
                chars[from..to].iter().collect::<String>().as_str(),
                "echo" | "printf"
            )
    })
}

/// Whether `word` opens a file, or makes the next word the file opened.
fn redirects(word: &str) -> bool {
    word.contains(['<', '>'])
}

/// Whether `word` is part of a comparison of numbers.
fn compared(word: &str) -> bool {
    matches!(
        word,
        "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge" | "=" | "==" | "!=" | "!" | "]"
    ) || word.bytes().all(|byte| byte.is_ascii_digit())
        || word.trim_matches('"').starts_with('$')
}

/// Whether `printf` only prints with `words`, its format and operands: `-v`,
/// bash's `%n` and arithmetic in a number's operand set a variable.
fn prints_only(
    chars: &[char],
    words: &[(usize, usize)],
    bindings: &HashMap<String, Binding>,
    budget: &ReplacementBudget,
) -> bool {
    let mut texts = words.iter().map(|&(start, end)| {
        let word = &chars[start..end];
        substitute_word(word, bindings, Receives::Text, budget)
            .unwrap_or_else(|| word.iter().collect::<String>())
    });
    texts.next().is_some_and(|format| {
        plain_format(&format) && sets_nothing(&format, texts.collect::<Vec<_>>().iter())
    })
}

/// Whether `format` is written out and has only `%s`, `%d` and `%i` fields.
pub(super) fn plain_format(format: &str) -> bool {
    let format = format.trim_matches(['"', '\'']);
    !format.starts_with('-')
        && !format.contains(['$', '`'])
        && fields(format).all(|field| matches!(field, Some('s' | 'd' | 'i')))
}

/// Whether each operand a `%d` or `%i` field of `format` takes is a status or
/// written out in digits. zsh reads such an operand as arithmetic, where `x=5`
/// and `x++` set `x`. The format is used again for operands past its fields.
pub(super) fn sets_nothing<'a>(format: &str, operands: impl Iterator<Item = &'a String>) -> bool {
    let fields: Vec<_> = fields(format).collect();
    operands.zip(fields.iter().cycle()).all(|(word, field)| {
        let word = word.trim_matches(['"', '\'']);
        *field == Some('s') || word == "$?" || word.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// The conversion letter of each `%` field in `format`.
fn fields(format: &str) -> impl Iterator<Item = Option<char>> {
    let format = format.replace("%%", "");
    let letters: Vec<Option<char>> = format
        .split('%')
        .skip(1)
        .map(|rest| {
            rest.trim_start_matches(|c: char| c.is_ascii_digit() || "+-. #".contains(c))
                .chars()
                .next()
        })
        .collect();
    letters.into_iter()
}

/// Whether a command that `receives` its words takes the status `name` holds
/// in `word`.
pub(super) fn written(receives: Receives, word: &[char], name: &str) -> bool {
    match receives {
        Receives::Anything => false,
        Receives::Number => whole_word(word, name),
        Receives::Text => true,
    }
}

/// The status opening `word` at `at`, `$?` or a pipeline stage's, written as
/// `0`, and the index after it, when a command that `receives` its words takes
/// it there. `for t in a b; do wc -l $t; echo "rc=$?"; done` prints the same
/// kind of number `r=$?; echo "rc=$r"` does, yet the loop reader refused every
/// special parameter, so the whole loop kept a review, or a block with no
/// approval to give when a step also ran a script.
pub(super) fn stage_written(
    receives: Receives,
    word: &[char],
    at: usize,
) -> Option<(String, usize)> {
    let rest = &word[at..];
    let length = stage_status(rest).or_else(|| rest.starts_with(&['$', '?']).then_some(2))?;
    let written = match receives {
        Receives::Anything => false,
        Receives::Number => unquoted(word).len() == length,
        Receives::Text => true,
    };
    written.then(|| ("0".to_string(), at + length))
}

/// Whether `word` is exactly a use of `name`: `$NAME` or `${NAME}`, bare or
/// double-quoted, never part of a path or an option.
fn whole_word(word: &[char], name: &str) -> bool {
    let word: String = word.iter().collect();
    let word = word
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(&word);
    word.strip_prefix('$').is_some_and(|rest| {
        rest == name
            || rest
                .strip_prefix('{')
                .and_then(|inner| inner.strip_suffix('}'))
                == Some(name)
    })
}

#[cfg(test)]
#[path = "chain_literals_exit_status_tests.rs"]
mod tests;

/// A name the chain may bind: an ordinary variable, or `status` holding a
/// saved exit status.
pub(super) fn bindable(name: &str, value: &str) -> bool {
    super::ordinary_shell_variable(name) || (name == "status" && value == EXIT_STATUS)
}

/// Holds `name` as `value`, or forgets it when the pass cannot know one.
pub(super) fn bind(
    bindings: &mut HashMap<String, Binding>,
    name: String,
    value: Option<String>,
    unconditional: bool,
) -> Option<()> {
    match value.filter(|value| bindable(&name, value)) {
        Some(value) => {
            let exit_status = value == EXIT_STATUS;
            bindings.insert(
                name,
                Binding {
                    value: if exit_status { "0".to_owned() } else { value },
                    exit_status,
                    unconditional,
                },
            );
        }
        None => {
            bindings.remove(&name);
        }
    }
    Some(())
}
