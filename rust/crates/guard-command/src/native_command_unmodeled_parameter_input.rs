//! Input redirects from a name the command itself binds.
//!
//! `for f in docs/*.md; do wc -l < "$f"; done` counts the lines of each file
//! the loop walks. The redirect opens that file for reading: it starts no
//! program and writes nothing. The workspace projection refuses every
//! computed redirect target, so once the pattern matched more names than the
//! loop unroller writes out, the loop blocked with no approval left to give.
//! The same read inside a substitution, `n=$(wc -l < "$f")`, did too.
//!
//! The shape is read here with each such redirect removed, which leaves the
//! programs the text names unchanged. Only a parameter the text binds itself
//! counts: a `for NAME in` header, a `read NAME` or a `NAME=` assignment. A
//! file named by the environment, as in `while read id; do gh pr view $id;
//! done < $FILE`, can feed any data to the loop, so it keeps its evaluation
//! failure. Only `<` with a bare or double-quoted `$NAME` or `${NAME}` target
//! is removed; a here-document, `<>`, a descriptor such as `0<`, an output
//! redirect, and a target with anything besides the one parameter stay as
//! written. This reading only decides whether the shape is reviewable; the
//! command that runs is the raw text, and the floor never drops below review.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::Regex;

/// `text` without each input redirect from a parameter it binds itself, or
/// `None` when it has none.
pub(super) fn without_bound_parameter_input(text: &str) -> Option<String> {
    let bound = bound_names(text);
    if bound.is_empty() || !text.contains('<') {
        return None;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut kept = String::with_capacity(text.len());
    let mut index = 0;
    let mut found = false;
    while index < chars.len() {
        if chars[index] == '<' {
            if let Some(end) = bound_redirect_end(&chars, index, &bound) {
                found = true;
                index = end;
                continue;
            }
        }
        kept.push(chars[index]);
        index += 1;
    }
    found.then_some(kept)
}

/// The index just past a `<` redirect at `start` whose whole target is one
/// bound parameter, or `None` when the `<` at `start` is anything else.
fn bound_redirect_end(chars: &[char], start: usize, bound: &BTreeSet<String>) -> Option<usize> {
    // `<<`, `<<<`, `<>`, `<&` and `<(` are other operators, and a digit or
    // word character in front makes a descriptor redirect such as `0<`.
    let before = start.checked_sub(1).map(|index| chars[index]);
    if before.is_some_and(|value| !matches!(value, ' ' | '\t' | '\n' | ';' | '(' | '|' | '&')) {
        return None;
    }
    let mut index = start + 1;
    if matches!(chars.get(index), Some('<' | '>' | '&' | '(')) {
        return None;
    }
    while matches!(chars.get(index), Some(' ' | '\t')) {
        index += 1;
    }
    let quoted = chars.get(index) == Some(&'"');
    if quoted {
        index += 1;
    }
    if chars.get(index) != Some(&'$') {
        return None;
    }
    index += 1;
    let braced = chars.get(index) == Some(&'{');
    if braced {
        index += 1;
    }
    let name_start = index;
    while chars
        .get(index)
        .is_some_and(|value| *value == '_' || value.is_ascii_alphanumeric())
    {
        index += 1;
    }
    let name: String = chars[name_start..index].iter().collect();
    if name.is_empty() || name.starts_with(|value: char| value.is_ascii_digit()) {
        return None;
    }
    if braced {
        if chars.get(index) != Some(&'}') {
            return None;
        }
        index += 1;
    }
    if quoted {
        if chars.get(index) != Some(&'"') {
            return None;
        }
        index += 1;
    }
    // The target ends where the word does: `"$f$g"`, `$f.bak` and `"$f"x`
    // name another file.
    let ends = chars
        .get(index)
        .is_none_or(|value| matches!(value, ' ' | '\t' | '\n' | ';' | ')' | '|' | '&'));
    (ends && bound.contains(&name)).then_some(index)
}

/// The names the text binds itself: `for NAME in`, `read [-OPTIONS] NAME...`
/// and `NAME=` at the start of a word.
fn bound_names(text: &str) -> BTreeSet<String> {
    static PATTERNS: OnceLock<[Regex; 3]> = OnceLock::new();
    let [for_header, read, assignment] = PATTERNS.get_or_init(|| {
        [
            Regex::new(r"(?:^|[\s;&|(])for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s").expect("for header"),
            Regex::new(r"(?:^|[\s;&|(])read((?:\s+-[A-Za-z]+)*(?:\s+[A-Za-z_][A-Za-z0-9_]*)+)")
                .expect("read names"),
            Regex::new(r"(?:^|[\s;&|(])([A-Za-z_][A-Za-z0-9_]*)=").expect("assignment"),
        ]
    });
    let mut names: BTreeSet<String> = BTreeSet::new();
    for capture in for_header.captures_iter(text) {
        names.insert(capture[1].to_owned());
    }
    for capture in assignment.captures_iter(text) {
        names.insert(capture[1].to_owned());
    }
    for capture in read.captures_iter(text) {
        names.extend(
            capture[1]
                .split_whitespace()
                .filter(|word| !word.starts_with('-'))
                .map(str::to_owned),
        );
    }
    names
}
