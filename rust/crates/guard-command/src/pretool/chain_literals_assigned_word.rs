//! Which words beside a value are no use of it and cannot change how it is
//! read: a `printf` format that stays apart from it, an option spelled like
//! its name, and a Git subcommand.

use crate::shell_structure::ShellCommandSubstitution;

#[path = "chain_literals_assigned_label.rs"]
mod label;
pub(super) use label::{printed_text, stored_by_joined_option};

/// Whether `word`, spelled with its quotes, holds a parenthesis the shell
/// reads as its own: the `()` of a function, the `(` of an array or a
/// subshell. One inside quotes or behind a backslash is text, as in the
/// filter of `gh api x --jq '(.a)'`. A `$'…'` word ends by rules of its own
/// and a word whose quote never closes is not one this can read, so a
/// parenthesis in either counts.
pub(super) fn bare_paren(word: &str) -> bool {
    if !word.contains(['(', ')']) {
        return false;
    }
    if word.contains("$'") {
        return true;
    }
    let (mut single, mut double, mut escaped) = (false, false, false);
    for character in word.chars() {
        if escaped {
            escaped = false;
        } else if single {
            single = character != '\'';
        } else {
            match character {
                '\\' => escaped = true,
                '\'' if !double => single = true,
                '"' => double = !double,
                '(' | ')' if !double => return true,
                _ => {}
            }
        }
    }
    single || double || escaped
}

/// Whether the expansion at `start` begins a word of its own after a
/// `printf` whose earlier words are all complete literals, so the value is
/// never part of the format. A quote still open before it
/// (`printf " $value" PATH`) puts the value inside the format word, where a
/// `%n` it holds would write a variable; so does an escaped blank
/// (`printf \ "$value"`). A value with no format word ahead of it
/// (`printf "$value"`) is the format itself.
///
/// The words are read strictly rather than with the full shell rules: each
/// must be plain characters, single-quoted text, or double-quoted text with
/// no expansion and no backslash that escapes a character. Anything else, including
/// an earlier substitution, keeps the value unread.
pub(super) fn own_word(masked: &[char], begin: usize, start: usize) -> bool {
    let before = &masked[begin..start];
    let head = before.strip_suffix(&['"']).unwrap_or(before);
    if !head.last().is_some_and(|c| matches!(c, ' ' | '\t')) {
        return false;
    }
    let mut words = Vec::new();
    let mut index = 0;
    while index < head.len() {
        if matches!(head[index], ' ' | '\t') {
            index += 1;
            continue;
        }
        let Some(end) = literal_word_end(head, index) else {
            return false;
        };
        words.push(head[index..end].iter().collect::<String>());
        index = end;
    }
    let words = super::display::after_openers(&words);
    words.len() >= 2 && words[0] == "printf"
}

/// The end of the literal word that starts at `index`, or `None` when the
/// word holds anything but plain characters and quoted literal text.
fn literal_word_end(head: &[char], mut index: usize) -> Option<usize> {
    while index < head.len() && !matches!(head[index], ' ' | '\t') {
        match head[index] {
            '\'' => {
                let close = head[index + 1..].iter().position(|&c| c == '\'')?;
                index += close + 2;
            }
            '"' => {
                let close = head[index + 1..].iter().position(|&c| c == '"')?;
                let body = &head[index + 1..index + 1 + close];
                // `\n` stays two characters inside double quotes; a
                // backslash before a quote, backslash or expansion does not.
                let escapes = body.iter().enumerate().any(|(at, &c)| {
                    c == '\\'
                        && body
                            .get(at + 1)
                            .is_none_or(|next| matches!(next, '\\' | '$' | '`'))
                });
                if escapes || body.iter().any(|c| matches!(c, '$' | '`')) {
                    return None;
                }
                index += close + 2;
            }
            c if c.is_ascii_alphanumeric()
                || matches!(c, '%' | '.' | '_' | ':' | '-' | '/' | '=' | ',') =>
            {
                index += 1;
            }
            _ => return None,
        }
    }
    Some(index)
}

/// Whether the name at `at` is the subcommand word of a plain `git` command,
/// as `rev` is in `git rev-parse` once an earlier round wrote a capture out
/// in place. Git reads that word as the command it runs, never as a shell
/// variable, so it reads no value. `git` must be the whole command word
/// before it, with only blanks between; a loop or branch may open it.
fn git_subcommand(chars: &[char], begin: usize, at: usize) -> bool {
    let before: String = chars[begin..at].iter().collect();
    let mut words: Vec<&str> = before
        .split([' ', '\t'])
        .filter(|w| !w.is_empty())
        .collect();
    if matches!(words.first(), Some(&("do" | "then" | "else"))) {
        words.remove(0);
    }
    words == ["git"] && before.ends_with([' ', '\t'])
}

/// Whether the name at `at` is an option's own, as `p` is in
/// `p=$(pgrep node); ps -p "$p"` and `name` in `find docs -name "$name"`. No
/// variable name starts with a dash, so such a word is one only to
/// arithmetic, as `n` is in `$((4 -n ))`, `a[4 -n ]` and `${a: -n }`. A
/// bracket before it in the command therefore refuses, and so does an
/// arithmetic opener anywhere earlier that is not in a substitution closed
/// since: `begin` restarts after a `{`, a `(` or a `|`, so the command alone
/// would not show the one it stands in. A command
/// that may do arithmetic on its own words refuses as well.
fn option_name(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    begin: usize,
    at: usize,
) -> bool {
    let after = chars[at..]
        .iter()
        .find(|c| !(c.is_ascii_alphanumeric() || **c == '_'));
    let before: String = chars[begin..at].iter().collect();
    let head = before.trim_end_matches('-');
    matches!(before.len() - head.len(), 1 | 2)
        && head.ends_with([' ', '\t'])
        && !before.contains(['(', '[', '{', '`', '\\'])
        && !calculates(&before)
        && !opens_arithmetic(chars, spans, at)
        && after.is_none_or(|c| matches!(c, ' ' | '\t' | '='))
}

/// Whether the command so far may evaluate a word as arithmetic: `let 4 -n`,
/// `declare -i x="4 -n"`, or a program word that is itself an expansion. zsh
/// also reads the operands of `test`, `exit` and a few more builtins that way.
/// A word that runs the next one, or a redirect in front, hides which program
/// it is, so any expansion or such builtin after it refuses. A quote still
/// open makes the name part of a longer word.
fn calculates(before: &str) -> bool {
    let words: Vec<String> = before
        .split_whitespace()
        .map(|word| word.replace(['"', '\''], ""))
        .collect();
    let open = |quote: char| before.matches(quote).count() % 2 == 1;
    let evaluates = |word: &String| word.contains('$') || EVALUATES.contains(&word.as_str());
    let program = command_word(before);
    let program = program.as_ref();
    open('"')
        || open('\'')
        || program.is_none_or(|program| {
            evaluates(program)
                || ((program.contains(['<', '>']) || RUNS_NEXT.contains(&program.as_str()))
                    && words.iter().any(evaluates))
        })
        || words.iter().any(|word| {
            matches!(
                word.as_str(),
                "let" | "declare" | "typeset" | "local" | "export" | "readonly" | "integer"
            )
        })
}

/// The first word that is no assignment, without its quotes. A blank inside
/// quotes is part of its word, so in `A='one two' builtin` the program is
/// `builtin`. The caller refused every backslash.
fn command_word(before: &str) -> Option<String> {
    let mut quote = None;
    before
        .split(|c: char| {
            match quote {
                Some(open) if c == open => quote = None,
                None if matches!(c, '"' | '\'') => quote = Some(c),
                _ => {}
            }
            quote.is_none() && c.is_whitespace()
        })
        .find(|word| !word.is_empty() && !word.contains('='))
        .map(|word| word.replace(['"', '\''], ""))
}

/// Builtins whose operands zsh evaluates as arithmetic.
const EVALUATES: [&str; 14] = [
    "test", "exit", "return", "break", "continue", "shift", "printf", "print", "float", "ulimit",
    "wait", "logout", "bye", "set",
];

/// Words that run the program named after them in the same shell.
const RUNS_NEXT: [&str; 17] = [
    "builtin",
    "command",
    "eval",
    "exec",
    "noglob",
    "nocorrect",
    "coproc",
    "time",
    "-",
    "!",
    "if",
    "then",
    "elif",
    "else",
    "while",
    "until",
    "do",
];

/// Whether the text before `end` holds `((`, a subscript, `$[` or a `${` that
/// is more than a plain `${NAME}`. Whether it is closed again is worked out
/// only for a whole substitution that ended earlier, as the one in
/// `job=$(gh run view --jq '.jobs[0].id'); gh run view --job "$job"`, which
/// cannot leave anything open after it.
fn opens_arithmetic(chars: &[char], spans: &[ShellCommandSubstitution], end: usize) -> bool {
    opens_unless(chars, spans, end, |_, _| false)
}

/// [`opens_arithmetic`], leaving out each character `literal` knows to open
/// nothing from its place and the character ahead of it.
fn opens_unless(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    end: usize,
    literal: impl Fn(usize, Option<char>) -> bool,
) -> bool {
    let earlier = &chars[..end];
    let closed = |at: usize| {
        spans
            .iter()
            .any(|span| span.start <= at && at < span.end && span.end <= end)
    };
    earlier.iter().enumerate().any(|(at, character)| {
        if !matches!(character, '(' | '[' | '{') || closed(at) {
            return false;
        }
        let previous = at.checked_sub(1).map(|at| earlier[at]);
        if literal(at, previous) {
            return false;
        }
        match character {
            '(' => previous == Some('('),
            '[' => {
                previous.is_some_and(|c| !matches!(c, ' ' | '\t' | '\n' | ';' | '&' | '|' | '['))
            }
            '{' if previous == Some('$') => {
                let close = earlier[at + 1..]
                    .iter()
                    .find(|c| !(c.is_ascii_alphanumeric() || **c == '_'));
                close != Some(&'}')
            }
            _ => false,
        }
    })
}

/// Whether the name at `at` is a word the shell hands on as it is written.
pub(super) fn plain(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    begin: usize,
    at: usize,
) -> bool {
    git_subcommand(chars, begin, at) || option_name(chars, spans, begin, at)
}

#[cfg(test)]
#[path = "chain_literals_assigned_word_tests.rs"]
mod tests;
