//! `S=$(cat VERSION); B=out/$S; ls $B`: a kept lookup put into a second name.

use std::collections::BTreeSet;

use super::{expands_a_name, is_assignment, loop_name, SHELL_PREFIXES};

/// `names` with every further name `pieces` put one of their values in.
///
/// `B=$S` reached review because the readers before this one replace a bare
/// copy, while `B=out/$S` blocked with no approval left to give. The second
/// name holds the looked-up value just as the first does, so it is followed
/// the same way: each program that expands it is a receiver, and a program it
/// spells keeps the block.
///
/// The names are collected before any receiver is read, because a loop's
/// second pass sees a value its body set further down:
/// `for i in a b; do gh pr view $B; B=x$S; done` hands the value to `gh`.
///
/// `None` when a second name leaves this shell: an `export` or a `declare`
/// hands it to every later program, which no statement shows.
pub(super) fn with_copies(pieces: &[String], names: &BTreeSet<String>) -> Option<BTreeSet<String>> {
    let mut all = names.clone();
    loop {
        let before = all.len();
        for piece in pieces {
            if !expands_a_name(piece, &all) {
                continue;
            }
            all.extend(loop_name(piece));
            all.extend(copied_names(piece).unwrap_or_default());
        }
        if all.len() == before {
            break;
        }
    }
    let copies: BTreeSet<&str> = all.difference(names).map(String::as_str).collect();
    let leaves = pieces.iter().any(|piece| {
        let mut words = statement_words(piece);
        words
            .next()
            .is_some_and(|word| EXPORTERS.contains(&word.trim_matches(['\'', '"', '\\'])))
            && words.any(|word| copies.contains(word.trim_matches(['\'', '"'])))
    });
    (!leaves).then_some(all)
}

/// Whether a statement only puts values in names `names` already follows, as
/// `n=$((n+1))` does: no program receives the value there. After `command`,
/// `builtin` or `nohup` the word names a program.
pub(super) fn assigns_followed_names(piece: &str, names: &BTreeSet<String>) -> bool {
    if copied_names(piece).is_some_and(|copied| copied.iter().all(|name| names.contains(name))) {
        return true;
    }
    let mut words = statement_words(piece).peekable();
    words.peek().is_some()
        && words.all(|word| {
            word.split_once('=')
                .is_some_and(|(name, _)| names.contains(name))
        })
}

/// Builtins that give a name to the programs started later, or change how the
/// shell treats it.
const EXPORTERS: &[&str] = &[
    "export", "declare", "typeset", "readonly", "local", "command", "builtin", "eval",
];

/// The words of a statement behind the keywords that open it.
fn statement_words(piece: &str) -> impl Iterator<Item = &str> {
    piece.split_whitespace().skip_while(|word| {
        SHELL_PREFIXES.contains(word) && !matches!(*word, "command" | "builtin" | "nohup")
    })
}

/// The names a statement made of nothing but assignments sets, or `None` for
/// any other statement. Each name must be one no program or shell reads as a
/// setting, so `PATH=$S:$PATH` keeps the block, and no value may run a
/// command of its own.
fn copied_names(piece: &str) -> Option<BTreeSet<String>> {
    let ordinary = crate::pretool::generic::chain_literals::shell_variable::ordinary_shell_variable;
    let start = statement_words(piece).next()?;
    let start = start.as_ptr() as usize - piece.as_ptr() as usize;
    let mut names = BTreeSet::new();
    for word in shell_words(&piece[start..])? {
        let (name, value) = word.split_once('=')?;
        if !is_assignment(word) || !ordinary(name) || value.contains(['`', '(', ')', '<', '>']) {
            return None;
        }
        names.insert(name.to_owned());
    }
    Some(names)
}

/// The words of `text`, split at blanks outside quotes, or `None` when a
/// quote never closes.
fn shell_words(text: &str) -> Option<Vec<&str>> {
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut words = Vec::new();
    let mut start = None;
    for (at, character) in text.char_indices() {
        let blank = character.is_whitespace() && !single && !double && !escaped;
        if blank {
            words.extend(start.take().map(|start| &text[start..at]));
            continue;
        }
        start = start.or(Some(at));
        match character {
            _ if escaped => escaped = false,
            '\'' if !double => single = !single,
            '\\' if !single => escaped = true,
            '"' if !single => double = !double,
            _ => {}
        }
    }
    words.extend(start.map(|start| &text[start..]));
    (!single && !double && !escaped).then_some(words)
}

#[cfg(test)]
#[path = "native_command_unmodeled_substitution_copies_tests.rs"]
mod tests;
