//! A `for` loop written as one item of a longer command list, as in
//! `gh pr list --limit 5; for n in 1 2; do gh pr view $n; done`.
//!
//! `for_loop_unroll` reads a command that is one loop on its own. Here each
//! loop over literal words is written out in its place, so the list above
//! becomes `gh pr list --limit 5; gh pr view 1; gh pr view 2`. The loop runs
//! its body once per word every time it runs, so the written-out list is the
//! same work, and each command in it still faces the ordinary proofs. The
//! rules about where a loop may stand and what it may hold live in
//! `for_loop_unroll::unroll_in_list`; anything else returns `None` and keeps
//! the existing review.
//!
//! The written-out list may grow to the longest command Guard parses, the
//! same limit a loop standing alone gets, so moving a long loop after another
//! step does not change its verdict.

use super::super::for_loop_unroll::unroll_in_list;
use super::next_construct;

const MAX_SPLICED_BYTES: usize = crate::MAX_COMMAND_BYTES;

/// Write each `NAME=literal` in `before` into `$NAME` / `${NAME}` in `construct`.
/// A value with another expansion, a space or a substitution is left alone.
fn plain_assignments(before: &str, construct: &str) -> String {
    // A comment or another line can hide a later assignment of the same name.
    if before.contains(['#', '\n']) {
        return construct.to_owned();
    }
    let mut bound = Vec::<(String, String)>::new();
    for piece in before.split(';') {
        let piece = piece.trim().trim_end_matches('&').trim();
        let Some((name, value)) = piece.split_once('=') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim().trim_matches(|c| c == '"' || c == '\'');
        if !plain_name(name)
            || value.is_empty()
            || value.contains(['$', '`', ' ', '\t', ';', '&', '|', '(', ')', '<', '>', '#'])
        {
            continue;
        }
        bound.retain(|(existing, _)| existing != name);
        bound.push((name.to_owned(), value.to_owned()));
    }
    let mut text = construct.to_owned();
    for (name, value) in bound {
        text = replace_name(&text, &name, &value);
    }
    text
}

fn plain_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn replace_name(text: &str, name: &str, value: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let mut out = String::new();
    let mut index = 0;
    while index < chars.len() {
        let braced = chars.get(index) == Some(&'$') && chars.get(index + 1) == Some(&'{');
        let start = index + 1 + usize::from(braced);
        let matches_name = chars.get(index) == Some(&'$') && chars[start..].starts_with(&name);
        let end = start + name.len();
        let continues = !braced
            && chars
                .get(end)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_');
        let closed = !braced || chars.get(end) == Some(&'}');
        if matches_name && closed && !continues {
            out.push_str(value);
            index = end + usize::from(braced);
            continue;
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

/// The command list with each top-level `for` loop written out, or `None`
/// when the command holds no such loop or anything around one is outside the
/// plain list grammar.
pub(in crate::pretool) fn spliced_loops(command: &str, home_dir: Option<&str>) -> Option<String> {
    if command
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
    {
        return None;
    }
    let mut rest = command.trim();
    let mut out = String::new();
    let mut spliced_any = false;
    while let Some(start) = next_construct(rest, "for")? {
        let (before, construct) = rest.split_at(start);
        let joined = before.trim_end();
        let gated = joined.ends_with("&&") || joined.ends_with("||");
        // `M=docs; for f in $M/notes.md` is the loop written over `docs/notes.md`.
        // Only a literal assignment is written in, and only into this loop.
        let rewritten = plain_assignments(before, construct);
        let (unrolled, tail) = unroll_in_list(&rewritten, home_dir, gated)?;
        let tail = construct
            .get(construct.len().saturating_sub(tail.len())..)
            .filter(|original| *original == tail)?;
        out.push_str(before);
        out.push_str(&unrolled);
        if !tail.is_empty() {
            out.push(' ');
        }
        if out.len() > MAX_SPLICED_BYTES {
            return None;
        }
        spliced_any = true;
        rest = tail;
    }
    out.push_str(rest);
    (spliced_any && out.len() <= MAX_SPLICED_BYTES).then_some(out)
}
