//! Whether an assignment in the text surely runs before what follows it.
//!
//! A number assigned to a name proves what arithmetic later reads only when
//! the assignment runs, in this shell, before the read. `n=5 true` sets `n`
//! for `true` alone, `(n=5)` and `n=5 &` set it in a child shell, and
//! `false && n=5` or `if false; then n=5; fi` may never run it. A binding
//! counts here only as a whole simple command at the top level: after the
//! start of the text, a `;` or a line break, outside every group, loop,
//! branch, subshell and quote, and ended by a `;`, a line break, `&&` or the
//! end of the text.

/// Names the shell sets without the text naming them: a bare `read` sets
/// `REPLY`, a bare `mapfile` `MAPFILE`, `getopts` `OPTARG` and `OPTIND`,
/// every command `_`, and `[[ =~ ]]` `BASH_REMATCH`. An earlier number
/// assignment of one proves nothing about what it holds later.
pub(super) const SHELL_SET_NAMES: &[&str] = &[
    "REPLY",
    "MAPFILE",
    "OPTARG",
    "OPTIND",
    "_",
    "COPROC",
    "BASH_REMATCH",
    "READLINE_LINE",
    "READLINE_POINT",
];

/// Openers and closers of a compound command, read as whole words.
const OPENERS: &[&str] = &["if", "while", "until", "for", "select", "case", "{"];
const CLOSERS: &[&str] = &["fi", "done", "esac", "}"];

/// Whether the assignment whose name starts at `start` and whose value ends
/// at `end` is a whole simple command at the top level of the text.
pub(super) fn runs_before_what_follows(chars: &[char], start: usize, end: usize) -> bool {
    starts_a_command(chars, start) && top_level(chars, start) && ends_a_command(chars, end)
}

fn starts_a_command(chars: &[char], start: usize) -> bool {
    let mut at = start;
    while at > 0 && matches!(chars[at - 1], ' ' | '\t') {
        at -= 1;
    }
    // The text carries one leading space, so index 0 is the start.
    at == 0 || chars[at - 1] == '\n' || (chars[at - 1] == ';' && (at < 2 || chars[at - 2] != ';'))
}

fn ends_a_command(chars: &[char], end: usize) -> bool {
    let mut at = end;
    while chars.get(at).is_some_and(|next| matches!(next, ' ' | '\t')) {
        at += 1;
    }
    match chars.get(at) {
        None | Some('\n') => true,
        Some(';') => chars.get(at + 1) != Some(&';'),
        Some('&') => chars.get(at + 1) == Some(&'&'),
        _ => false,
    }
}

/// Whether `index` lies outside every quote, parenthesis and compound
/// command the text before it opened. Counting an opener it does not close
/// only makes the answer `false`, which keeps the block.
fn top_level(chars: &[char], index: usize) -> bool {
    // Parentheses and compound words count apart, so the `)` that ends a
    // `case` pattern cannot close the `case` itself.
    let (mut parens, mut compounds) = (0usize, 0usize);
    let (mut single, mut double, mut escaped) = (false, false, false);
    for at in 0..index {
        let character = chars[at];
        if escaped {
            escaped = false;
        } else if single {
            single = character != '\'';
        } else {
            match character {
                '\\' => escaped = true,
                '\'' if !double => single = true,
                '"' => double = !double,
                '(' if !double => parens += 1,
                ')' if !double => parens = parens.saturating_sub(1),
                _ if !double && word_starts(chars, at) => {
                    let word = word_at(chars, at);
                    if OPENERS.contains(&word.as_str()) {
                        compounds += 1;
                    } else if CLOSERS.contains(&word.as_str()) {
                        compounds = compounds.saturating_sub(1);
                    }
                }
                _ => {}
            }
        }
    }
    parens == 0 && compounds == 0 && !single && !double && !escaped
}

pub(super) fn word_starts(chars: &[char], at: usize) -> bool {
    !separator(chars[at]) && (at == 0 || separator(chars[at - 1]))
}

fn word_at(chars: &[char], at: usize) -> String {
    chars[at..]
        .iter()
        .take_while(|&&character| !separator(character))
        .collect()
}

fn separator(character: char) -> bool {
    character.is_whitespace() || matches!(character, ';' | '&' | '|' | '(' | ')')
}
