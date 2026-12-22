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

#[path = "native_command_unmodeled_parameter_scope.rs"]
mod scope;

/// `text` without each input redirect from a parameter it binds itself, or
/// `None` when it has none.
pub(super) fn without_bound_parameter_input(text: &str) -> Option<String> {
    if !text.is_ascii() || text.contains("<<") || !text.contains('<') {
        return None;
    }
    let (binding, syntax) = syntax_only(text)?;
    // Quoted text and comments compare nothing: `grep -F '$['` is data.
    if compares(&syntax) {
        return None;
    }
    let syntax: Vec<char> = syntax.chars().collect();
    let bound = bound_names(&binding, &scope::scopes(&binding)?);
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
    bound: &BTreeMap<String, Vec<(usize, usize)>>,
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
    // A name bound inside `( … )` or `$( … )` is gone once the group closes.
    let bound_before = bound
        .get(&name)
        .is_some_and(|scopes| scopes.iter().any(|&(at, end)| at < start && start < end));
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

/// Whether `<` may be a comparison rather than a redirect: inside `(( … ))`,
/// `$(( … ))`, `$[ … ]` or `[[ … ]]` it compares two values. Any such span
/// holding a `<` keeps the evaluation failure. `text` has quoted spans and
/// comments masked, except a `$[` inside double quotes, which still expands.
fn compares(text: &str) -> bool {
    if text.contains("$[") {
        return true;
    }
    let bytes = text.as_bytes();
    let mut index = 0;
    while index + 1 < bytes.len() {
        let span_end = match &bytes[index..index + 2] {
            b"((" => {
                let mut depth = 0usize;
                let mut end = bytes.len();
                for (offset, &value) in bytes[index..].iter().enumerate() {
                    match value {
                        b'(' => depth += 1,
                        b')' => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                end = index + offset;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                Some(end)
            }
            b"[[" => Some(
                text[index..]
                    .find("]]")
                    .map_or(bytes.len(), |end| index + end),
            ),
            _ => None,
        };
        if let Some(end) = span_end {
            if bytes[index..end].contains(&b'<') {
                return true;
            }
            index = end.max(index + 1);
        } else {
            index += 1;
        }
    }
    false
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
            // `"$[1<2]"` still compares inside double quotes.
            (Context::Double, '$') if next == Some('[') => width = 2,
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

/// The names the text binds itself, each with where it is bound and where the
/// group holding that binding closes: `for NAME in`, `read [-OPTIONS] NAME...`
/// and a `NAME=` that is the whole simple command, each where a command
/// starts. `echo f=1`, `echo read f` and `f=1 true` bind nothing for a later
/// command. `text` is ASCII, so a byte offset is a character index.
fn bound_names(text: &str, scopes: &scope::Scopes) -> BTreeMap<String, Vec<(usize, usize)>> {
    static PATTERNS: OnceLock<[Regex; 3]> = OnceLock::new();
    let [for_header, read, assignment] = PATTERNS.get_or_init(|| {
        [
            Regex::new(r"(?:^|[\s;&|(])(for[ \t]+([A-Za-z_][A-Za-z0-9_]*))[ \t]+in\s")
                .expect("for header"),
            // A newline ends the command, so the names stop there. The names
            // may all sit in the options, as the array of `read -af`.
            Regex::new(
                r"(?:^|[\s;&|(])(read((?:[ \t]+-[A-Za-z]+)*(?:[ \t]+[A-Za-z_][A-Za-z0-9_]*)*))",
            )
            .expect("read names"),
            Regex::new(r"(?:^|[\s;&|(])(([A-Za-z_][A-Za-z0-9_]*)=)").expect("assignment"),
        ]
    });
    let mut names: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
    let mut bind = |name: &str, at: usize| {
        names
            .entry(name.to_owned())
            .or_default()
            .push((at, scopes.end(at)));
    };
    for capture in for_header.captures_iter(text) {
        let (Some(command), Some(name)) = (capture.get(1), capture.get(2)) else {
            continue;
        };
        if command_position(text, command.start()) {
            bind(name.as_str(), name.start());
        }
    }
    for capture in assignment.captures_iter(text) {
        let (Some(command), Some(name)) = (capture.get(1), capture.get(2)) else {
            continue;
        };
        if command_position(text, command.start()) && assignments_only(text, command.end()) {
            bind(name.as_str(), name.start());
        }
    }
    for capture in read.captures_iter(text) {
        let (Some(command), Some(words)) = (capture.get(1), capture.get(2)) else {
            continue;
        };
        if !command_position(text, command.start()) {
            continue;
        }
        // `-d`, `-i`, `-n`, `-N`, `-p`, `-t` and `-u` take a value, which
        // names no variable read sets. `-a` takes the name of the one array
        // it sets. The value is the rest of the cluster or the next word.
        let mut takes_value = None;
        for word in words.as_str().split_whitespace() {
            if let Some(array) = takes_value.take() {
                if array {
                    bind(word, words.start());
                    break;
                }
                continue;
            }
            let Some(flags) = word.strip_prefix('-') else {
                bind(word, words.start());
                continue;
            };
            let Some(option) = flags.find(['a', 'd', 'i', 'n', 'N', 'p', 't', 'u']) else {
                continue;
            };
            let value = &flags[option + 1..];
            let array = flags.as_bytes()[option] == b'a';
            if value.is_empty() {
                takes_value = Some(array);
            } else if array {
                bind(value, words.start());
                break;
            }
        }
    }
    names
}

/// Whether the simple command holding the assignment whose value starts at
/// `value_start` is nothing but assignments, so each persists for the
/// commands after it. `f=1 true` only sets `f` in the environment of `true`.
fn assignments_only(text: &str, value_start: usize) -> bool {
    let bytes = text.as_bytes();
    let mut index = value_start;
    let mut depth = 0usize;
    while let Some(&value) = bytes.get(index) {
        match value {
            b'(' => depth += 1,
            b')' if depth > 0 => depth -= 1,
            b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b')' if depth == 0 => break,
            _ => {}
        }
        index += 1;
    }
    while matches!(bytes.get(index), Some(b' ' | b'\t')) {
        index += 1;
    }
    match bytes.get(index) {
        None | Some(b'\n' | b';' | b'&' | b'|' | b')') => true,
        Some(_) => {
            let rest = &text[index..];
            let name_end = rest
                .find(|value: char| value != '_' && !value.is_ascii_alphanumeric())
                .unwrap_or(rest.len());
            name_end > 0
                && !rest.starts_with(|value: char| value.is_ascii_digit())
                && rest[name_end..].starts_with('=')
                && assignments_only(text, index + name_end + 1)
        }
    }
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
