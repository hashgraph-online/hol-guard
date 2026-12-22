//! Reads the words after a finished `$(...)` as the rest of the command that
//! holds it.
//!
//! The leading-word scans split at every `)`, so in `echo "$(cat a) $(cat b)"`
//! the text after the first substitution read as a new command whose program
//! was the bare `$` of the second. That is the spelling of a hidden program
//! name, so an ordinary two-value message blocked with no approval left to
//! give, while either half alone reached review.

use super::{expansion, is_assignment, substitution, unquoted_literal, SHELL_PREFIXES};

/// The text a substitution prints, inside a word that names no program.
const PRINTED: char = '_';

/// Shell keywords and builtins that run an operand, or bind a name to a
/// program. What a substitution prints there is a program the text never
/// spells: `trap` runs its text when the signal arrives, `coproc` runs the
/// word after it, and `mapfile -C` and `compgen -C` call the one they are
/// handed.
const RUNS_ITS_OPERAND: &[&str] = &[
    "trap",
    "coproc",
    "mapfile",
    "readarray",
    "complete",
    "compgen",
    "bind",
    "enable",
    "hash",
    "alias",
    "fc",
];

/// `text` with each substitution that stands in an operand or an assigned
/// value replaced by a plain character, and the commands it runs moved to
/// statements of their own. Whitespace inside double quotes is joined, since
/// the shell splits no words there.
///
/// `None` keeps the reading the caller already has. A substitution where a
/// program name could stand is one such case, so `$(cat a) b` and
/// `< in $(cat a) $X` stay refused, and so is any text whose quoting,
/// comments or nesting this reader does not follow. `text` has had its
/// single-quoted spans reduced by `unquoted_literal`.
pub(super) fn as_operands(text: &str) -> Option<String> {
    if !text.contains("$(")
        || text.contains("<<")
        || text.contains('`')
        || crate::parser_brace_command::brace_runs_a_command(text)
    {
        return None;
    }
    let chars: Vec<char> = expansion::as_bare_parameters(text).chars().collect();
    let mut outer = String::with_capacity(chars.len());
    let mut inner = String::new();
    let mut statement = Statement::default();
    let (mut double, mut index) = (false, 0);
    while index < chars.len() {
        let character = chars[index];
        if character == '\\' {
            let next = *chars.get(index + 1)?;
            outer.extend([character, next]);
            statement.word.extend([character, next]);
            index += 2;
            continue;
        }
        if character == '$' && chars.get(index + 1) == Some(&'(') {
            if !statement.names_its_program() {
                return None;
            }
            let close = substitution::closing_parenthesis(&chars, index + 2)?;
            let commands: String = chars[index + 2..close].iter().collect();
            // The search for the close reads neither comments nor labels, and
            // a `)` in either ends the substitution early.
            if commands.contains('#') || commands.split_whitespace().any(|word| word == "case") {
                return None;
            }
            // Quoting starts afresh inside `$(...)`, so single quotes that the
            // caller kept as text of a surrounding `"..."` quote here: the
            // `(.)` of `"$(jq 'group_by(.)' f)"` is part of a filter.
            inner.push_str(&unquoted_literal(&commands));
            inner.push('\n');
            outer.push(PRINTED);
            statement.word.push(PRINTED);
            index = close + 1;
            continue;
        }
        index += 1;
        match character {
            '"' => double = !double,
            _ if double && character.is_whitespace() => {
                outer.push(PRINTED);
                statement.word.push(PRINTED);
                continue;
            }
            _ if double => {}
            '\'' => return None,
            '#' if statement.word.is_empty() => return None,
            ';' | '&' | '|' | '(' | ')' | '{' | '}' | '\n' => {
                outer.push(character);
                statement = Statement::default();
                continue;
            }
            _ if character.is_whitespace() => {
                outer.push(character);
                statement.finish_word();
                continue;
            }
            _ => {}
        }
        outer.push(character);
        statement.word.push(character);
    }
    // The inner commands come first: nothing they hold can open a construct
    // that hides a later statement.
    (!double).then(|| inner + &outer)
}

/// The simple command being read.
#[derive(Default)]
struct Statement {
    word: String,
    /// Whether the first word that is neither a keyword nor an assignment
    /// spells its program out. `None` until that word is finished.
    literal_program: Option<bool>,
}

impl Statement {
    fn finish_word(&mut self) {
        let word = std::mem::take(&mut self.word);
        // The shell drops the quotes of `tr""ap`, and `command` or `builtin`
        // can stand in front of it, so the word counts wherever it is.
        if RUNS_ITS_OPERAND.contains(&word.replace('"', "").as_str()) {
            self.literal_program = Some(false);
        }
        if word.is_empty()
            || self.literal_program.is_some()
            || SHELL_PREFIXES.contains(&word.as_str())
            || is_assignment(&word)
        {
            return;
        }
        self.literal_program = Some(
            matches!(word.as_str(), "[" | "[[")
                || word.chars().all(|character| {
                    character.is_alphanumeric()
                        || matches!(character, '_' | '-' | '.' | '/' | '+' | ':' | '~' | '"')
                }),
        );
    }

    /// Whether a substitution here is an operand of a program the text
    /// spells, or part of a value it assigns.
    fn names_its_program(&self) -> bool {
        self.literal_program
            .unwrap_or_else(|| is_assignment(&self.word))
    }
}

#[cfg(test)]
#[path = "native_command_unmodeled_substitution_operands_tests.rs"]
mod tests;
