//! Whether a Python or Node script is proven to write no file. Everything it
//! imports, calls and reaches as a member must be listed here; a form this
//! cannot read is not proven.
//!
//! A proven script imports only the listed standard modules and leaves
//! `sys.path` alone, so it runs no code of the workspace or of its folder, as
//! long as nothing beside it takes a standard module's name ([`shadowed`]).

use crate::pretool::script_content::Language;
use std::path::Path;

#[path = "workspace_contained_scratch_proven_lists.rs"]
mod lists;
use lists::{
    python_from, PYTHON_BUILTINS, PYTHON_KEYWORDS, PYTHON_MEMBERS, PYTHON_MODULES, PYTHON_OS,
    PYTHON_REFUSED,
};
#[path = "workspace_contained_scratch_proven_stdlib.rs"]
mod stdlib;
use stdlib::PYTHON_STDLIB;

#[derive(Clone, PartialEq)]
enum Token {
    Name(String),
    Text(String),
    Number,
    Mark(char),
}

/// Whether the script `text` is proven to write no file.
pub(super) fn reads_only(language: Language, text: &str) -> bool {
    if reread_by_interpreter(language, text) {
        return false;
    }
    let mut tokens = Vec::new();
    match language {
        Language::Python => scan_python(text, &mut tokens).is_some() && python(&tokens),
        Language::Node => node::scan(text, &mut tokens).is_some() && node::reads(&tokens),
    }
}

/// Whether the interpreter would split or decode `text` other than the scan
/// here does: a byte order mark, a line ended by anything but a newline, a
/// Python encoding cookie, or an HTML comment mark in Node.
fn reread_by_interpreter(language: Language, text: &str) -> bool {
    let lone_return = text
        .match_indices('\r')
        .any(|(at, _)| !text[at + 1..].starts_with('\n'));
    let controls = text.chars().any(|c| !c.is_ascii() && c.is_control());
    if text.starts_with('\u{feff}') || lone_return || controls {
        return true;
    }
    match language {
        Language::Python => text.split('\n').take(2).any(other_encoding),
        Language::Node => ["<!--", "-->", "\u{2028}", "\u{2029}"]
            .iter()
            .any(|form| text.contains(form)),
    }
}

/// Whether `line` is an encoding cookie naming anything but UTF-8.
fn other_encoding(line: &str) -> bool {
    let Some(comment) = line.trim_start().strip_prefix('#') else {
        return false;
    };
    comment.match_indices("coding").any(|(at, word)| {
        comment[at + word.len()..]
            .strip_prefix([':', '='])
            .is_some_and(|rest| {
                let name: String = rest
                    .trim_start_matches([' ', '\t'])
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c))
                    .collect();
                !name.eq_ignore_ascii_case("utf-8")
            })
    })
}

/// Whether the Python script at `script` imports anything while something
/// beside it has a standard module's name, which Python would load first.
pub(super) fn shadowed(script: &Path, text: &str) -> bool {
    let mut tokens = Vec::new();
    if scan_python(text, &mut tokens).is_none() {
        return true;
    }
    if !tokens
        .iter()
        .any(|token| matches!(name(Some(token)), Some("import")))
    {
        return false;
    }
    let Some(Ok(listing)) = script.parent().map(std::fs::read_dir) else {
        return true;
    };
    listing.into_iter().any(|entry| {
        let Ok(entry) = entry else {
            return true;
        };
        let file = entry.file_name();
        let Some(file) = file.to_str() else {
            return true;
        };
        let module = file.split('.').next().unwrap_or_default();
        let importable = entry.path().is_dir()
            || [".py", ".pyc", ".pyw", ".so", ".pyd"]
                .iter()
                .any(|end| file.ends_with(end));
        importable
            && file != "__pycache__"
            && (module.starts_with('_') || PYTHON_STDLIB.contains(&module))
    })
}

/// The tokens of Python `text`, with the expressions of an f-string read as
/// code after the string that holds them.
fn scan_python(text: &str, tokens: &mut Vec<Token>) -> Option<()> {
    let chars: Vec<char> = text.chars().collect();
    let mut at = 0;
    while at < chars.len() {
        let c = chars[at];
        if c == '#' {
            while at < chars.len() && chars[at] != '\n' {
                at += 1;
            }
        } else if c == '"' || c == '\'' {
            let prefix = match tokens.last() {
                Some(Token::Name(name))
                    if at > 0
                        && chars[at - 1].is_ascii_alphabetic()
                        && name.len() <= 2
                        && name.chars().all(|p| "rRbBuUfF".contains(p)) =>
                {
                    let name = name.to_ascii_lowercase();
                    tokens.pop();
                    name
                }
                // A prefix not listed, such as `t`, may run what it holds.
                Some(Token::Name(_))
                    if at > 0
                        && (chars[at - 1].is_ascii_alphanumeric() || chars[at - 1] == '_') =>
                {
                    return None;
                }
                _ => String::new(),
            };
            let triple = chars.get(at + 1) == Some(&c) && chars.get(at + 2) == Some(&c);
            let width = if triple { 3 } else { 1 };
            let start = at + width;
            let mut end = start;
            loop {
                if end >= chars.len() || (!triple && chars[end] == '\n') {
                    return None;
                }
                if chars[end] == '\\' {
                    end += 2;
                    continue;
                }
                if chars[end] == c
                    && (!triple
                        || (chars.get(end + 1) == Some(&c) && chars.get(end + 2) == Some(&c)))
                {
                    break;
                }
                end += 1;
            }
            let body: String = chars.get(start..end)?.iter().collect();
            tokens.push(Token::Text(body.clone()));
            if prefix.contains('f') {
                for expression in braced(&body, "{")? {
                    // A comment here would hide where the expression ends.
                    if expression.contains('#') {
                        return None;
                    }
                    tokens.push(Token::Mark(';'));
                    scan_python(&expression, tokens)?;
                }
                tokens.push(Token::Mark(';'));
            }
            at = end + width;
        } else if c.is_ascii_alphabetic() || c == '_' {
            let start = at;
            while at < chars.len() && (chars[at].is_ascii_alphanumeric() || chars[at] == '_') {
                at += 1;
            }
            tokens.push(Token::Name(chars[start..at].iter().collect()));
        } else if c.is_ascii_digit() {
            while at < chars.len() && (chars[at].is_ascii_alphanumeric() || chars[at] == '_') {
                at += 1;
            }
            tokens.push(Token::Number);
        } else if !c.is_ascii() || c == '\\' || c == '@' {
            return None;
        } else {
            if !c.is_whitespace() {
                tokens.push(Token::Mark(c));
            }
            at += 1;
        }
    }
    Some(())
}

/// The expressions `open` starts in a format string; `{{` is a brace.
fn braced(body: &str, open: &str) -> Option<Vec<String>> {
    let mut found = Vec::new();
    let mut rest = body;
    while let Some(at) = rest.find(open) {
        let after = &rest[at + open.len()..];
        if open == "{" && after.starts_with('{') {
            rest = &after[1..];
            continue;
        }
        let mut depth = 1usize;
        let end = after.char_indices().find_map(|(index, c)| {
            match c {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
            (depth == 0).then_some(index)
        })?;
        found.push(after[..end].to_string());
        rest = &after[end + 1..];
    }
    Some(found)
}

fn name(token: Option<&Token>) -> Option<&str> {
    match token {
        Some(Token::Name(name)) => Some(name),
        _ => None,
    }
}

fn mark(token: Option<&Token>, c: char) -> bool {
    token == Some(&Token::Mark(c))
}

/// The arguments of the call opened at `tokens[open]`, split at its commas.
fn arguments(tokens: &[Token], open: usize) -> Option<Vec<&[Token]>> {
    let mut depth = 0usize;
    let mut start = open + 1;
    let mut found = Vec::new();
    for (at, token) in tokens.iter().enumerate().skip(open) {
        match token {
            Token::Mark('(' | '[' | '{') => depth += 1,
            Token::Mark(')' | ']' | '}') => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    if at > start {
                        found.push(&tokens[start..at]);
                    }
                    return Some(found);
                }
            }
            Token::Mark(',') if depth == 1 => {
                found.push(&tokens[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    None
}

/// Whether an `open` call names only literal read modes: in `mode=`, and in
/// the positional argument `position`, or in every one when the owner of the
/// call, and so where its mode stands, is not known.
fn opens_to_read(tokens: &[Token], open: usize, position: Option<usize>) -> bool {
    let Some(arguments) = arguments(tokens, open) else {
        return false;
    };
    let reading = |value: &[Token]| {
        matches!(value, [Token::Text(mode)]
            if !mode.is_empty() && mode.chars().all(|c| "rbt".contains(c)))
    };
    arguments.iter().enumerate().all(|(index, argument)| {
        if mark(argument.first(), '*') {
            return false;
        }
        match (name(argument.first()), mark(argument.get(1), '=')) {
            (Some("mode"), true) => reading(&argument[2..]),
            (Some("opener"), true) => false,
            (Some(_), true) => true,
            _ => position.is_some_and(|position| index != position) || reading(argument),
        }
    })
}

/// The names the script's own definitions and safe imports bind, or `None`
/// for an import that is not listed.
fn python_imports(tokens: &[Token]) -> Option<(Vec<&str>, Vec<bool>)> {
    let mut bound = Vec::new();
    let mut statement = vec![false; tokens.len()];
    let mut at = 0;
    while at < tokens.len() {
        match name(tokens.get(at)) {
            Some("def" | "class") => bound.extend(name(tokens.get(at + 1))),
            Some(word @ ("import" | "from")) => {
                let start = at;
                let module = name(tokens.get(at + 1))?;
                if !PYTHON_MODULES.contains(&module) {
                    return None;
                }
                at += 2;
                while mark(tokens.get(at), '.') {
                    at += 2;
                }
                if word == "from" {
                    if name(tokens.get(at)) != Some("import") {
                        return None;
                    }
                    let grouped = mark(tokens.get(at + 1), '(');
                    at += 1 + usize::from(grouped);
                    loop {
                        let imported = name(tokens.get(at))?;
                        let listed = python_from(module).contains(&imported);
                        if !listed || name(tokens.get(at + 1)) == Some("as") {
                            return None;
                        }
                        bound.push(imported);
                        at += 1;
                        if !mark(tokens.get(at), ',') {
                            break;
                        }
                        at += 1;
                    }
                    at += usize::from(grouped);
                } else {
                    // `import a as b`: an alias is read through its members.
                    if name(tokens.get(at)) == Some("as") {
                        if name(tokens.get(at + 1))? != module {
                            return None;
                        }
                        at += 2;
                    }
                    if mark(tokens.get(at), ',') {
                        return None;
                    }
                }
                statement[start..at.min(tokens.len())].fill(true);
                continue;
            }
            _ => {}
        }
        at += 1;
    }
    Some((bound, statement))
}

fn python(tokens: &[Token]) -> bool {
    let Some((bound, imports)) = python_imports(tokens) else {
        return false;
    };
    if path_class_escapes(tokens, &imports) {
        return false;
    }
    tokens.iter().enumerate().all(|(at, token)| {
        if imports[at] {
            return true;
        }
        let previous = at.checked_sub(1).and_then(|before| tokens.get(before));
        let next = tokens.get(at + 1);
        match token {
            // A call of a call or of an item is not named.
            Token::Mark('(') => !(mark(previous, ')') || mark(previous, ']')),
            Token::Name(word) if mark(previous, '.') => {
                python_member(tokens, at, word, mark(next, '('))
            }
            Token::Name(word) => {
                let word = word.as_str();
                if PYTHON_REFUSED.contains(&word)
                    || (word.starts_with("__") && !matches!(word, "__name__" | "__file__"))
                    || (word.starts_with("__") && mark(next, '.'))
                {
                    return false;
                }
                // A module is only ever asked for one of its members.
                if PYTHON_MODULES.contains(&word) && !bound.contains(&word) && !mark(next, '.') {
                    return !matches!(word, "os" | "sys" | "io" | "pathlib" | "glob");
                }
                if word == "open" {
                    return mark(next, '(') && opens_to_read(tokens, at + 1, Some(1));
                }
                !mark(next, '(')
                    || PYTHON_KEYWORDS.contains(&word)
                    || PYTHON_BUILTINS.contains(&word)
                    || bound.contains(&word)
            }
            _ => true,
        }
    })
}

/// Whether a script that calls a `replace` also hands the path class around:
/// `Path.replace(a, b)` moves a file, in the shape of a `str.replace`. Only a
/// call of the class and an annotation leave it where it is.
fn path_class_escapes(tokens: &[Token], imports: &[bool]) -> bool {
    let named = |word: &str| tokens.iter().any(|token| name(Some(token)) == Some(word));
    if !named("replace") {
        return false;
    }
    let lambda = named("lambda");
    tokens.iter().enumerate().any(|(at, token)| {
        if imports[at] || !matches!(name(Some(token)), Some("Path" | "PurePath")) {
            return false;
        }
        let before = |back: usize| at.checked_sub(back).and_then(|index| tokens.get(index));
        let result = mark(before(1), '>') && mark(before(2), '-');
        let parameter = !lambda
            && mark(before(1), ':')
            && name(before(2)).is_some()
            && (mark(before(3), '(') || mark(before(3), ','))
            && enclosing(&tokens[..at]) == Some('(');
        !(mark(tokens.get(at + 1), '(') || result || parameter)
    })
}

/// The bracket still open at the end of `tokens`.
fn enclosing(tokens: &[Token]) -> Option<char> {
    let mut closed = 0usize;
    for token in tokens.iter().rev() {
        match token {
            Token::Mark(')' | ']' | '}') => closed += 1,
            Token::Mark(open @ ('(' | '[' | '{')) => {
                if closed == 0 {
                    return Some(*open);
                }
                closed -= 1;
            }
            _ => {}
        }
    }
    None
}

/// Whether the member `word` at `tokens[at]` is one that only reads.
fn python_member(tokens: &[Token], at: usize, word: &str, called: bool) -> bool {
    let owner = at.checked_sub(2).and_then(|index| name(tokens.get(index)));
    if owner == Some("os") {
        return PYTHON_OS.contains(&word);
    }
    match word {
        "open" => called && opens_to_read(tokens, at + 1, (owner == Some("io")).then_some(1)),
        // A folder added to the import path could stand in for a module.
        "path" if owner == Some("sys") => false,
        // `str.replace` takes two arguments; a path's takes one and moves it.
        // An unpacked argument could be none at all.
        "replace" => {
            called
                && arguments(tokens, at + 1).is_some_and(|given| {
                    given.len() >= 2 && !given.iter().any(|one| mark(one.first(), '*'))
                })
        }
        // A list's or a dict's `copy` takes nothing; a path's writes its target.
        "copy" => called && arguments(tokens, at + 1).is_some_and(|given| given.is_empty()),
        "write" => {
            called
                && matches!(owner, Some("stdout" | "stderr"))
                && name(at.checked_sub(4).and_then(|index| tokens.get(index))) == Some("sys")
        }
        _ => PYTHON_MEMBERS.contains(&word),
    }
}

#[path = "workspace_contained_scratch_proven_node.rs"]
mod node;

#[cfg(test)]
#[path = "workspace_contained_scratch_proven_tests.rs"]
mod tests;
