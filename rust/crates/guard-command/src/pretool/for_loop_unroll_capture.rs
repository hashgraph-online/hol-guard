//! A body item that keeps a command's output in a variable of its own,
//! `n=$(wc -l "$f")`, and the later reads of that variable.
//!
//! The written-out list runs the same assignments in the same order the loop
//! ran them, so a later `"$n"` reads in the unrolled text the value it read in
//! the loop, and the proofs that follow decide the substitution and every
//! read of its value the way they decide the same text written by hand. Only
//! a lower-case name no shell treats specially is read this way, and only as
//! a whole item at the top of the body: a name such as `PATH` or `IFS` changes
//! what later commands run or how they split, and an assignment in front of a
//! command word binds that command's environment rather than the shell's.

use super::{plain_substitution, Mode};

/// Reads `NAME=$( … )` at the top of the body when `item`, the text read so
/// far, is `NAME=` alone and `chars[*i]` opens the substitution. `Some(false)`
/// leaves the `$` to the caller; `None` refuses the loop, as for a
/// substitution with more text after it in the same item.
pub(super) fn assignment(
    chars: &[(usize, char)],
    i: &mut usize,
    item: &mut String,
    (name, mode, depth): (&str, Mode, usize),
    captured: &mut Vec<String>,
) -> Option<bool> {
    let opens = chars.get(*i).is_some_and(|(_, c)| *c == '(');
    let kept = (mode == Mode::Substitute && depth == 0 && !name.is_empty() && opens)
        .then(|| opened(item, name))
        .flatten();
    let Some(kept) = kept else {
        return Some(false);
    };
    item.push_str(&plain_substitution(chars, i, name, mode)?);
    if !chars.get(*i).is_some_and(|(_, c)| matches!(c, ';' | '\n')) {
        return None;
    }
    captured.push(kept);
    Some(true)
}

/// A read of `ident` that is not the loop variable: in an argument, a name an
/// earlier item kept a command's output in reads, in the written-out list,
/// the value that item left, as it did in the loop. Any other name refuses.
pub(super) fn read(
    ident: &str,
    braced: bool,
    argument: bool,
    captured: &[String],
) -> Option<String> {
    (argument && captured.iter().any(|kept| kept == ident)).then(|| {
        if braced {
            format!("${{{ident}}}")
        } else {
            format!("${ident}")
        }
    })
}

/// The kept names a read in `item`, the text read so far, may take: all of
/// them in an `echo` or `printf` stage, which only prints the value, and none
/// anywhere else. A value handed to a launcher, an interpreter, a `trap` or a
/// test that ends a poll keeps the loop refused.
pub(super) fn readable<'a>(item: &str, captured: &'a [String]) -> &'a [String] {
    if matches!(
        stage(item).split_whitespace().next(),
        Some("echo" | "printf")
    ) {
        captured
    } else {
        &[]
    }
}

/// The text of the pipeline stage `item` ends in: what follows the last `|` or
/// `&` outside quotes. A separator inside quotes, as in `printf '%s | %s\n'`,
/// is text the program prints.
fn stage(item: &str) -> &str {
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut start = 0;
    for (index, character) in item.char_indices() {
        if escaped {
            escaped = false;
        } else if single {
            single = character != '\'';
        } else {
            match character {
                '\\' => escaped = true,
                '\'' if !double => single = true,
                '"' => double = !double,
                '|' | '&' if !double => start = index + 1,
                _ => {}
            }
        }
    }
    &item[start..]
}

/// The name `item`, the text read so far, assigns when it is `NAME=` alone.
fn opened(item: &str, loop_name: &str) -> Option<String> {
    let ident = item.trim_start().strip_suffix('=')?;
    (ident != loop_name && kept_name(ident)).then(|| ident.to_owned())
}

/// Whether `item` is a whole item [`assignment`] read: `NAME=$( … )`, one
/// substitution that closes at the end of the value.
pub(super) fn standalone(item: &str) -> bool {
    item.trim().split_once('=').is_some_and(|(ident, value)| {
        kept_name(ident) && value.starts_with("$(") && closes_last(&value[1..])
    })
}

/// Whether the parenthesis that opens `text` closes at its last character.
/// Quotes are not read, so a parenthesis inside one only ever makes the
/// count close early or late and refuses.
fn closes_last(text: &str) -> bool {
    let mut depth = 0usize;
    for (index, c) in text.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return index + 1 == text.len();
                }
            }
            _ => {}
        }
    }
    false
}

fn kept_name(ident: &str) -> bool {
    let mut chars = ident.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && super::super::ordinary_loop_name(ident)
}
