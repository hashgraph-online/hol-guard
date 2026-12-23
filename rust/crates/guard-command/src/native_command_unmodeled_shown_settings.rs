//! `for t in a b; do CARGO_INCREMENTAL=0 cargo test $t; done`: a simple
//! command whose literal settings the text shows in full.

use super::{is_assignment, substitution};

/// Keywords that may stand in front of a simple command. After `command` or
/// `nohup` a `NAME=value` word is a program name, so they are not here.
const KEYWORDS: &[&str] = &[
    "do", "then", "else", "elif", "while", "until", "if", "!", "time",
];

/// Builtins that bind names themselves: a setting in front of one does not
/// show what the builtin goes on to set.
const BINDERS: &[&str] = &[
    "export", "declare", "typeset", "readonly", "local", "unset", "alias",
];

/// Whether every setting `piece` makes is one the text shows and a person can
/// judge, so the command beside it reads as if the setting were not there.
///
/// `CARGO_INCREMENTAL=0 cargo test` alone reaches a review. Inside a loop, or
/// beside a redirect, the same words looked as if they moved data and the
/// command blocked with no approval left to give it. Three forms pass:
///
/// - settings in front of a program, each one
///   [`crate::pretool::shown_prefix_setting`] accepts for that program. No
///   name that steers lookup, loading, a compiler, Git, a home or a
///   credential does (`PATH`, `LD_PRELOAD`, `CC`, `GIT_SSH_COMMAND`), and a
///   search path such as `PYTHONPATH` only in front of its own toolchain.
///   `NODE_OPTIONS` passes when it only sizes the engine or changes what it
///   prints, as it does behind `export`;
/// - `unset` of names whose absence changes no program, loader or
///   configuration ([`crate::pretool::shown_cleared_setting`]);
/// - a statement of quoted literals for ordinary shell variables, such as
///   `M="two words"`, which the unquoted spelling already passes.
///
/// A value that keeps a substitution's output passes only as the whole value
/// of an ordinary setting in front of a program, one that expands
/// a parameter only as the `$PWD` or `$HOME` root of such a search path, and an option (`unset -f`) or a program built from an expansion is
/// not read here.
pub(super) fn shows_its_settings(piece: &str) -> bool {
    let Some(words) = shell_words(piece) else {
        return false;
    };
    let mut words = words
        .into_iter()
        .skip_while(|word| KEYWORDS.contains(word))
        .peekable();
    if words.next_if_eq(&"unset").is_some() {
        return words.peek().is_some() && words.all(crate::pretool::shown_cleared_setting);
    }
    let mut settings = Vec::new();
    let mut any_looked_up = false;
    while let Some(word) = words.next_if(|word| is_assignment(word)) {
        let Some((name, value)) = word.split_once('=') else {
            return false;
        };
        // The text shows the command an ordinary setting's value comes from.
        let looked_up = value.trim_matches('"') == substitution::OUTPUT
            && substitution::names_an_ordinary_setting(word);
        let Some(value) = plain(value).or(looked_up.then_some("1")) else {
            return false;
        };
        any_looked_up |= looked_up;
        settings.push((name, value));
    }
    if settings.is_empty() {
        return false;
    }
    match words.next() {
        Some(program) => {
            plain(program.strip_prefix("~/").unwrap_or(program)).is_some_and(|program| {
                program.starts_with(|first: char| {
                    first.is_ascii_alphanumeric() || matches!(first, '.' | '/' | '_')
                }) && !program.contains('$')
                    && !BINDERS.contains(&program)
                    && settings.iter().all(|(name, value)| {
                        crate::pretool::shown_prefix_setting(name, value, program)
                            || (*name == "NODE_OPTIONS"
                                && guard_contracts::node_options_inert(value))
                    })
            })
        }
        None => settings.iter().all(|(name, value)| {
            !any_looked_up
                && !value.contains('$')
                && crate::pretool::generic::chain_literals::shell_variable::ordinary_shell_variable(
                    name,
                )
        }),
    }
}

/// Whether any command in `text` starts a program behind a setting whose value
/// a substitution looks up. The review names the lookup, not its value.
pub(crate) fn hands_over_a_looked_up_setting(text: &str) -> bool {
    let plain = substitution::with_plain_backticks(text);
    substitution::bounded_substitutions(&plain)
        .or_else(|| substitution::reviewable_substitutions(&plain))
        .or_else(|| super::heredoc::substitutions_after_data_heredocs(text))
        .is_some_and(|bounded| {
            super::command_pieces(&bounded.text)
                .into_iter()
                .any(piece_hands_over_a_looked_up_setting)
        })
}

/// Whether `piece` starts a program behind a setting that holds a
/// substitution's output, as `SHA=$(git rev-parse HEAD) make check` does.
fn piece_hands_over_a_looked_up_setting(piece: &str) -> bool {
    let Some(words) = shell_words(piece) else {
        return false;
    };
    let mut words = words
        .into_iter()
        .skip_while(|word| KEYWORDS.contains(word))
        .peekable();
    let mut looked_up = false;
    while let Some(word) = words.next_if(|word| is_assignment(word)) {
        looked_up |= word.contains(substitution::OUTPUT);
    }
    looked_up && words.next().is_some()
}

/// `value` without the double quotes around it, when it runs nothing and
/// holds no other quoting. A parameter stays for the caller to judge.
fn plain(value: &str) -> Option<&str> {
    let bare = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(value);
    (!bare.contains(['`', '~', '\\', '"']) && !bare.contains(substitution::OUTPUT)).then_some(bare)
}

/// The words of `piece`, split at the spaces outside double quotes. `None`
/// for an open quote or a backslash.
fn shell_words(piece: &str) -> Option<Vec<&str>> {
    let mut words = Vec::new();
    let (mut start, mut quoted) = (None, false);
    for (index, character) in piece.char_indices() {
        if character == '\\' {
            return None;
        }
        quoted ^= character == '"';
        if character.is_whitespace() && !quoted {
            words.extend(start.take().map(|start: usize| &piece[start..index]));
        } else {
            start.get_or_insert(index);
        }
    }
    words.extend(start.map(|start| &piece[start..]));
    (!quoted).then_some(words)
}

#[cfg(test)]
#[path = "native_command_unmodeled_shown_settings_tests.rs"]
mod tests;
