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

#[path = "control_flow_chain_kept.rs"]
mod kept;

const MAX_SPLICED_BYTES: usize = crate::MAX_COMMAND_BYTES;

/// Write each `NAME=literal` in `before` into `$NAME` / `${NAME}` in `construct`.
///
/// Anything that is not a plain literal assignment leaves the loop unchanged.
/// A later `M=$HOME/.ssh`, a quoted `;`, or a `read` would otherwise keep an
/// older literal and judge a different path from the one the shell opens.
/// The loop's own name is not written in: `for M in ...` rebinds `M`.
fn plain_assignments(before: &str, construct: &str) -> String {
    // A comment, or a quote around a separator, can hide a value.
    if before.contains(['#', '\'', '`', '\\']) {
        return construct.to_owned();
    }
    let iterator = loop_name(construct);
    let mut bound = Vec::<(String, String)>::new();
    // Past an `&&` inside the list a lookup that failed leaves the next name
    // unset, so only the one that joins the loop itself is taken off.
    let before = before.trim_end();
    let before = before.strip_suffix("&&").unwrap_or(before);
    for piece in before.split([';', '\n']) {
        let piece = piece.trim();
        if piece.is_empty() {
            continue;
        }
        let Some((name, value)) = piece.split_once('=') else {
            return construct.to_owned();
        };
        let name = name.trim();
        // The shell holds a command's output here, not an earlier literal.
        if plain_name(name) && kept::is_masked(value) {
            bound.retain(|(existing, _)| existing != name);
            continue;
        }
        if !plain_name(name) || value != value.trim() || !literal_value(value) {
            return construct.to_owned();
        }
        bound.retain(|(existing, _)| existing != name);
        bound.push((name.to_owned(), value.to_owned()));
    }
    let mut text = construct.to_owned();
    for (name, value) in bound {
        // The body can assign the name again. Writing the earlier literal
        // into that use would judge a path the shell does not open.
        // `$P` as the program is not a folder. Writing `/bin/rm` there turns
        // an unbound command into a review of `rm`.
        if iterator == Some(name.as_str())
            || body_sets(construct, &name)
            || used_as_command(construct, &name)
        {
            continue;
        }
        text = replace_name(&text, &name, &value);
    }
    text
}

fn literal_value(value: &str) -> bool {
    !value.is_empty()
        && !value.contains([
            '$', '`', '~', ' ', '\t', ';', '&', '|', '(', ')', '<', '>', '#', '\'', '"', '\\',
        ])
}

/// Whether the loop body can change `name` before a later `$name` expands.
///
/// A reference such as `$name` is not a change. An assignment, `+=`, or a
/// builtin that takes the bare name is.
fn body_sets(construct: &str, name: &str) -> bool {
    let body = construct
        .split_once(" do")
        .map(|(_, rest)| rest)
        .unwrap_or(construct);
    // The value may start with a letter, so `NAME=` is a match at its left
    // edge alone. `M=src/../../.ssh` still changes `M`.
    let assignments = [format!("{name}="), format!("{name}+=")];
    if assignments.iter().any(|form| word_starts(body, form)) {
        return true;
    }
    let forms = [
        format!("read {name}"),
        format!("unset {name}"),
        format!("export {name}"),
        format!("declare {name}"),
        format!("local {name}"),
        format!("typeset {name}"),
        format!("printf -v {name}"),
        format!("printf -v{name}"),
        format!("eval {name}"),
    ];
    forms.iter().any(|form| word_has(body, form))
}

fn word_starts(text: &str, form: &str) -> bool {
    let mut rest = text;
    while let Some(index) = rest.find(form) {
        let boundary = index == 0
            || rest[..index]
                .chars()
                .next_back()
                .is_some_and(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        if boundary {
            return true;
        }
        rest = &rest[index + 1..];
    }
    false
}

fn word_has(text: &str, form: &str) -> bool {
    let mut rest = text;
    while let Some(index) = rest.find(form) {
        let boundary = index == 0
            || rest[..index]
                .chars()
                .next_back()
                .is_some_and(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        let after = index + form.len();
        let closed = rest[after..]
            .chars()
            .next()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        if boundary && closed {
            return true;
        }
        rest = &rest[index + 1..];
    }
    false
}

/// Whether `$name` or `${name}` is the program of a command, not a path.
fn used_as_command(construct: &str, name: &str) -> bool {
    let chars: Vec<char> = construct.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let mut index = 0;
    let mut single = false;
    let mut double = false;
    while index < chars.len() {
        let character = chars[index];
        if !single && character == '\\' {
            index += 2;
            continue;
        }
        if character == '\'' && !double {
            single = !single;
            index += 1;
            continue;
        }
        if character == '"' && !single {
            double = !double;
            index += 1;
            continue;
        }
        let braced = chars.get(index) == Some(&'$') && chars.get(index + 1) == Some(&'{');
        let start = index + 1 + usize::from(braced);
        let matches_name =
            !single && chars.get(index) == Some(&'$') && chars[start..].starts_with(&name);
        let end = start + name.len();
        let continues = !braced
            && chars
                .get(end)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_');
        let closed = !braced || chars.get(end) == Some(&'}');
        if matches_name && closed && !continues {
            let after = end + usize::from(braced);
            let path = chars.get(after) == Some(&'/');
            if !path && command_position(&chars, index) {
                return true;
            }
            index = after;
            continue;
        }
        index += 1;
    }
    false
}

fn command_position(chars: &[char], at: usize) -> bool {
    let mut index = at;
    while index > 0 && chars[index - 1].is_whitespace() {
        index -= 1;
    }
    if index == 0 {
        return true;
    }
    let previous = chars[index - 1];
    if matches!(previous, ';' | '|' | '&' | '\n' | '(' | ')') {
        return true;
    }
    index >= 2
        && chars[index - 2..index] == ['d', 'o']
        && (index == 2 || !chars[index - 3].is_ascii_alphanumeric())
}

/// The name in `for NAME in ...`, which the shell binds from the list.
fn loop_name(construct: &str) -> Option<&str> {
    let rest = construct.trim_start().strip_prefix("for")?.trim_start();
    let name = rest.split_whitespace().next()?;
    plain_name(name).then_some(name)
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
    let mut single = false;
    let mut double = false;
    while index < chars.len() {
        let character = chars[index];
        if !single && character == '\\' {
            out.push(character);
            index += 1;
            if let Some(escaped) = chars.get(index) {
                out.push(*escaped);
                index += 1;
            }
            continue;
        }
        if character == '\'' && !double {
            single = !single;
            out.push(character);
            index += 1;
            continue;
        }
        if character == '"' && !single {
            double = !double;
            out.push(character);
            index += 1;
            continue;
        }
        let braced = chars.get(index) == Some(&'$') && chars.get(index + 1) == Some(&'{');
        let start = index + 1 + usize::from(braced);
        let matches_name =
            !single && chars.get(index) == Some(&'$') && chars[start..].starts_with(&name);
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
    // Names an earlier step of the list keeps a command's output in.
    let mut kept = Vec::<String>::new();
    loop {
        let (masked, names) = kept::masked(rest);
        let Some(start) = next_construct(&masked, "for")? else {
            break;
        };
        let (before, construct) = rest.split_at(start);
        kept.extend(
            names
                .into_iter()
                .filter(|(at, _)| *at < start)
                .map(|(_, name)| name),
        );
        // A read after the loop would find the loop's last word, not the
        // output the written-out list still shows in front of it.
        if loop_name(construct).is_some_and(|name| kept.iter().any(|kept| kept == name)) {
            return None;
        }
        // Beside an interpreter the output may be, or name, the program that
        // runs, so that list keeps the answer it has with the loop unread.
        if !kept.is_empty() && !crate::native_command_controls::interpreter_free(construct) {
            return None;
        }
        let joined = before.trim_end();
        let gated = joined.ends_with("&&") || joined.ends_with("||");
        // `M=docs; for f in $M/notes.md` is the loop written over `docs/notes.md`.
        // Only a literal assignment is written in, and only into this loop.
        let rewritten = plain_assignments(&masked[..start], construct);
        let (unrolled, tail) = unroll_in_list(&rewritten, home_dir, gated, &kept)?;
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
