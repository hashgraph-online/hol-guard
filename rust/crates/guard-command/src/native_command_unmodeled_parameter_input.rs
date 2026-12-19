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
//! counts: a `for NAME in` header, a `read NAME` or a `NAME=` assignment
//! written as shell syntax ahead of the redirect, never inside quotes, a
//! comment or a later step. A file named by the environment, as in
//! `while read id; do gh pr view $id; done < $FILE`, can feed any data to the
//! loop, so it keeps its evaluation failure, as does text with a
//! here-document, a backquote or a character outside ASCII. Only `<` with a
//! bare or double-quoted `$NAME` or `${NAME}` target is removed, attached to
//! the word before it or not; `<<`, `<>`, a descriptor such as `0<` or
//! `{fd}<`, an escaped `\<`, an output redirect, and a target with anything
//! besides the one parameter stay as written. This reading only decides
//! whether the shape is reviewable; the command that runs is the raw text,
//! and the floor never drops below review.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use regex::Regex;

/// `text` without each input redirect from a parameter it binds itself, or
/// `None` when it has none.
pub(super) fn without_bound_parameter_input(text: &str) -> Option<String> {
    if !text.is_ascii() || text.contains("<<") || !text.contains('<') {
        return None;
    }
    let (binding, syntax) = syntax_only(text)?;
    let syntax: Vec<char> = syntax.chars().collect();
    let bound = bound_names(&binding);
    if bound.is_empty() {
        return None;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut kept = String::with_capacity(text.len());
    let mut index = 0;
    let mut found = false;
    while index < chars.len() {
        // A `<` inside quotes or a comment is text, not a redirect.
        if chars[index] == '<' && syntax.get(index) == Some(&'<') {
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
fn bound_redirect_end(
    chars: &[char],
    start: usize,
    bound: &BTreeMap<String, usize>,
) -> Option<usize> {
    // `<<`, `<<<`, `<>`, `<&` and `<(` are other operators.
    if !plain_input_operator(chars, start) {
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
    let bound_before = bound.get(&name).is_some_and(|&at| at < start);
    (ends && bound_before).then_some(index)
}

/// Whether the `<` at `start` opens standard input rather than a descriptor.
/// The word it is attached to, as in `wc -l<"$f"`, is the command's own
/// argument, but all digits (`0<`), a `{fd}` name or a trailing backslash
/// make it something else.
fn plain_input_operator(chars: &[char], start: usize) -> bool {
    let breaks = |value: char| " \t\n;()|&<>".contains(value);
    let mut word_start = start;
    while word_start > 0 && !breaks(chars[word_start - 1]) {
        word_start -= 1;
    }
    let word = &chars[word_start..start];
    match start.checked_sub(1).map(|index| chars[index]) {
        None => true,
        Some(' ' | '\t' | '\n' | ';' | '(' | '|' | '&') => true,
        Some(_) if word.is_empty() => false,
        Some(_) => {
            let trailing = word
                .iter()
                .rev()
                .take_while(|&&value| value == '\\')
                .count();
            let descriptor = word.iter().all(char::is_ascii_digit)
                || (word.first() == Some(&'{') && word.last() == Some(&'}'));
            !descriptor && trailing % 2 == 0
        }
    }
}

/// Two copies of `text` with every quoted span, every comment and every
/// escaped character replaced by `.`, which no name or operator contains. In
/// the first, a substitution inside double quotes is masked whole too, so only
/// top-level shell syntax binds a name. In the second it is kept, since a
/// redirect there is still shell syntax. `None` when a quote or substitution
/// never closes or a backquote appears.
fn syntax_only(text: &str) -> Option<(String, String)> {
    #[derive(Clone, Copy, PartialEq)]
    enum Context {
        Code(usize),
        Single,
        Double,
    }
    let chars: Vec<char> = text.chars().collect();
    let mut stack = vec![Context::Code(0)];
    let mut out = String::with_capacity(text.len());
    let mut syntax = String::with_capacity(text.len());
    let mut index = 0;
    while index < chars.len() {
        let value = chars[index];
        let next = chars.get(index + 1).copied();
        let quoted = stack
            .iter()
            .any(|context| matches!(context, Context::Single | Context::Double));
        let mut width = 1;
        let mut masked = false;
        match (*stack.last()?, value) {
            (_, '`') => return None,
            (Context::Single, '\'') => {
                stack.pop();
                masked = true;
            }
            (Context::Single, _) => masked = true,
            (Context::Double | Context::Code(_), '\\') => {
                width = 2;
                masked = true;
            }
            (Context::Double, '"') => {
                stack.pop();
                masked = true;
            }
            (Context::Double | Context::Code(_), '$') if next == Some('(') => {
                stack.push(Context::Code(0));
                width = 2;
            }
            (Context::Double, _) => masked = true,
            (Context::Code(_), '\'') => {
                stack.push(Context::Single);
                masked = true;
            }
            (Context::Code(_), '"') => {
                stack.push(Context::Double);
                masked = true;
            }
            (Context::Code(depth), '(') => *stack.last_mut()? = Context::Code(depth + 1),
            (Context::Code(depth), ')') if stack.len() > 1 => {
                if depth == 0 {
                    stack.pop();
                } else {
                    *stack.last_mut()? = Context::Code(depth - 1);
                }
            }
            (Context::Code(_), '#') if index == 0 || " \t\n;&|(".contains(chars[index - 1]) => {
                width = chars[index..]
                    .iter()
                    .position(|&value| value == '\n')
                    .unwrap_or(chars.len() - index);
                masked = true;
            }
            _ => {}
        }
        let end = (index + width).min(chars.len());
        for &value in &chars[index..end] {
            out.push(if masked || quoted { '.' } else { value });
            syntax.push(if masked { '.' } else { value });
        }
        index = end;
    }
    (stack.len() == 1).then_some((out, syntax))
}

/// The names the text binds itself, each with where it is first bound:
/// `for NAME in`, `read [-OPTIONS] NAME...` and `NAME=`, each where a command
/// starts. `echo f=1` and `echo read f` bind nothing. `text` is ASCII, so a
/// byte offset is a character index.
fn bound_names(text: &str) -> BTreeMap<String, usize> {
    static PATTERNS: OnceLock<[Regex; 3]> = OnceLock::new();
    let [for_header, read, assignment] = PATTERNS.get_or_init(|| {
        [
            Regex::new(r"(?:^|[\s;&|(])(for\s+([A-Za-z_][A-Za-z0-9_]*))\s+in\s")
                .expect("for header"),
            Regex::new(r"(?:^|[\s;&|(])(read((?:\s+-[A-Za-z]+)*(?:\s+[A-Za-z_][A-Za-z0-9_]*)+))")
                .expect("read names"),
            Regex::new(r"(?:^|[\s;&|(])(([A-Za-z_][A-Za-z0-9_]*)=)").expect("assignment"),
        ]
    });
    let mut names: BTreeMap<String, usize> = BTreeMap::new();
    let mut bind = |name: &str, at: usize| {
        let first = names.entry(name.to_owned()).or_insert(at);
        *first = (*first).min(at);
    };
    for pattern in [for_header, assignment] {
        for capture in pattern.captures_iter(text) {
            let (Some(command), Some(name)) = (capture.get(1), capture.get(2)) else {
                continue;
            };
            if command_position(text, command.start()) {
                bind(name.as_str(), name.start());
            }
        }
    }
    for capture in read.captures_iter(text) {
        let (Some(command), Some(words)) = (capture.get(1), capture.get(2)) else {
            continue;
        };
        if !command_position(text, command.start()) {
            continue;
        }
        for word in words.as_str().split_whitespace() {
            if !word.starts_with('-') {
                bind(word, words.start());
            }
        }
    }
    names
}

/// Whether the word at `start` begins a command: it opens the text or follows
/// a command separator, a reserved word that a command follows, or an
/// assignment that is itself in command position.
fn command_position(text: &str, start: usize) -> bool {
    let before = text[..start].trim_end_matches([' ', '\t']);
    if before.is_empty() || before.ends_with([';', '&', '|', '(', '\n']) {
        return true;
    }
    let word_start = before
        .rfind(|value: char| " \t\n;&|(".contains(value))
        .map_or(0, |index| index + 1);
    let word = &before[word_start..];
    let reserved = matches!(
        word,
        "do" | "then" | "else" | "elif" | "if" | "while" | "until" | "{" | "!"
    );
    let assignment = word.split_once('=').is_some_and(|(name, _)| {
        name.starts_with(|value: char| value == '_' || value.is_ascii_alphabetic())
            && name
                .chars()
                .all(|value| value == '_' || value.is_ascii_alphanumeric())
    });
    (reserved || assignment) && command_position(text, word_start)
}
