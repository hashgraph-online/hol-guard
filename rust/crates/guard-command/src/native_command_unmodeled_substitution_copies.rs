//! `S=$(cat VERSION); B=out/$S; ls $B`: a kept lookup put into a second name.

use std::collections::BTreeSet;

use super::super::compound::split_unquoted;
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
            let settings = assignments(piece).unwrap_or_default();
            let copies = settings
                .into_iter()
                .filter(|(_, value)| expands_a_name(value, &all))
                .map(|(name, _)| name.to_owned());
            all.extend(copies.collect::<Vec<_>>());
        }
        if all.len() == before {
            break;
        }
    }
    let copies: BTreeSet<&str> = all.difference(names).map(String::as_str).collect();
    let everything = !copies.is_empty() && pieces.iter().any(|piece| exports_every_name(piece));
    let leaves = pieces.iter().any(|piece| {
        let mut words = statement_words(piece);
        words
            .next()
            .is_some_and(|word| EXPORTERS.contains(&word.trim_matches(['\'', '"', '\\'])))
            && words.any(|word| copies.contains(declared_name(word)))
    });
    (!leaves && !everything).then_some(all)
}

/// Whether a statement only puts values in names `names` already follows, as
/// `n=$((n+1))` does: no program receives the value there. After `command`,
/// `builtin` or `nohup` the word names a program.
pub(super) fn assigns_followed_names(piece: &str, names: &BTreeSet<String>) -> bool {
    if assignments(piece).is_some_and(|settings| {
        settings
            .iter()
            .all(|(name, value)| names.contains(*name) || !expands_a_name(value, names))
    }) {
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

/// The name a declaration's word gives an attribute or a value: `B` in `B`,
/// `B=0`, `B+=0`, `B[1]=0` and `"B=0"`.
fn declared_name(word: &str) -> &str {
    let word = word.trim_start_matches(['\'', '"', '\\']);
    word.find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .map_or(word, |end| &word[..end])
}

/// The words of a statement behind the group and the keywords that open it.
fn statement_words(piece: &str) -> impl Iterator<Item = &str> {
    let inside = piece.trim_start_matches(|c: char| c.is_whitespace() || "({".contains(c));
    inside.split_whitespace().skip_while(|word| {
        SHELL_PREFIXES.contains(word) && !matches!(*word, "command" | "builtin" | "nohup")
    })
}

/// Whether the statement makes the shell export every name set after it.
fn exports_every_name(piece: &str) -> bool {
    let mut words = statement_words(piece);
    matches!(words.next(), Some("set" | "setopt"))
        && words.any(|word| {
            word.to_ascii_lowercase().replace('_', "") == "allexport"
                || (word.starts_with('-') && word.contains('a'))
        })
}

/// The names and values a statement made of nothing but assignments sets, or `None` for
/// any other statement. Each name must be one no program or shell reads as a
/// setting, so `PATH=$S:$PATH` keeps the block, and no value may run a
/// command of its own.
fn assignments(piece: &str) -> Option<Vec<(&str, &str)>> {
    let ordinary = crate::pretool::generic::chain_literals::shell_variable::ordinary_shell_variable;
    let start = statement_words(piece).next()?;
    let start = start.as_ptr() as usize - piece.as_ptr() as usize;
    let mut settings = Vec::new();
    let words = split_unquoted(&piece[start..], char::is_whitespace)?;
    for word in words.into_iter().filter(|word| !word.is_empty()) {
        let (name, value) = word.split_once('=')?;
        if !is_assignment(word) || !ordinary(name) || value.contains(['`', '(', ')', '<', '>']) {
            return None;
        }
        settings.push((name, value));
    }
    Some(settings)
}

#[cfg(test)]
#[path = "native_command_unmodeled_substitution_copies_tests.rs"]
mod tests;
