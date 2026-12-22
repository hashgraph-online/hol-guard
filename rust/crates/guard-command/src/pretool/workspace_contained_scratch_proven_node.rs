//! The Node half of the proven-read screen: the same rule, for the forms
//! Node binds and reaches its file functions by.

use super::{arguments, braced, mark, name, Token};

const NODE_MODULES: &[&str] = &["assert", "crypto", "fs", "os", "path", "url", "util"];
const NODE_FS: &[&str] = &[
    "existsSync",
    "readFileSync",
    "readdirSync",
    "statSync",
    "lstatSync",
    "realpathSync",
];
const NODE_CALLS: &[&str] = &[
    "Array",
    "Boolean",
    "Date",
    "Error",
    "Map",
    "Number",
    "Object",
    "RegExp",
    "Set",
    "String",
    "parseFloat",
    "parseInt",
    "require",
];
const NODE_MEMBERS: &[&str] = &[
    "argv",
    "assign",
    "basename",
    "byteLength",
    "concat",
    "createHash",
    "cwd",
    "digest",
    "dirname",
    "endsWith",
    "entries",
    "error",
    "every",
    "exit",
    "exitCode",
    "extname",
    "filter",
    "find",
    "findIndex",
    "flat",
    "flatMap",
    "floor",
    "forEach",
    "from",
    "get",
    "has",
    "includes",
    "indexOf",
    "isArray",
    "isDirectory",
    "isFile",
    "join",
    "keys",
    "length",
    "log",
    "map",
    "max",
    "min",
    "mtime",
    "name",
    "padEnd",
    "padStart",
    "parse",
    "push",
    "reduce",
    "relative",
    "resolve",
    "reverse",
    "round",
    "set",
    "size",
    "slice",
    "some",
    "sort",
    "split",
    "startsWith",
    "stderr",
    "stdout",
    "stringify",
    "toFixed",
    "toLowerCase",
    "toString",
    "toUpperCase",
    "trim",
    "update",
    "values",
    "warn",
    "add",
];
const NODE_REFUSED: &[&str] = &[
    "Function",
    "Reflect",
    "constructor",
    "eval",
    "global",
    "globalThis",
    "module",
    "this",
    "__proto__",
    // The second of a module's own arguments is `require`.
    "arguments",
    "prototype",
    "Proxy",
];
const NODE_KEYWORDS: &[&str] = &[
    "async", "await", "break", "case", "catch", "const", "continue", "default", "else", "for",
    "function", "if", "in", "let", "new", "of", "return", "switch", "throw", "try", "typeof",
    "var", "while",
];

/// The tokens of Node `text`, with the expressions of a template read as code.
/// A `/` outside a comment is not read: it may open a regular expression,
/// which would be taken for code and its quotes for strings.
pub(super) fn scan(text: &str, tokens: &mut Vec<Token>) -> Option<()> {
    let chars: Vec<char> = text.chars().collect();
    let mut at = 0;
    while at < chars.len() {
        let c = chars[at];
        let next = chars.get(at + 1).copied();
        if c == '/' && next == Some('/') {
            while at < chars.len() && chars[at] != '\n' {
                at += 1;
            }
        } else if c == '/' && next == Some('*') {
            at += 2;
            while at + 1 < chars.len() && !(chars[at] == '*' && chars[at + 1] == '/') {
                at += 1;
            }
            at += 2;
        } else if c == '/' {
            return None;
        } else if matches!(c, '"' | '\'' | '`') {
            // A template after a value calls it.
            if c == '`' && tokens.last().is_some_and(value) {
                return None;
            }
            let mut end = at + 1;
            loop {
                if end >= chars.len() || (c != '`' && chars[end] == '\n') {
                    return None;
                }
                if chars[end] == '\\' {
                    end += 2;
                    continue;
                }
                if chars[end] == c {
                    break;
                }
                end += 1;
            }
            let body: String = chars.get(at + 1..end)?.iter().collect();
            tokens.push(Token::Text(body.clone()));
            if c == '`' {
                for expression in braced(&body, "${")? {
                    tokens.push(Token::Mark(';'));
                    scan(&expression, tokens)?;
                }
                tokens.push(Token::Mark(';'));
            }
            at = end + 1;
        } else if c.is_ascii_alphabetic() || c == '_' || c == '$' {
            let start = at;
            while at < chars.len()
                && (chars[at].is_ascii_alphanumeric() || "_$".contains(chars[at]))
            {
                at += 1;
            }
            tokens.push(Token::Name(chars[start..at].iter().collect()));
        } else if c.is_ascii_digit() {
            while at < chars.len() && (chars[at].is_ascii_alphanumeric() || chars[at] == '_') {
                at += 1;
            }
            tokens.push(Token::Number);
        } else if !c.is_ascii() || c == '\\' || c == '@' || c == '#' {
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

/// Whether `token` can end a value that a `[`, or a template, would act on.
fn value(token: &Token) -> bool {
    match token {
        Token::Name(word) => !NODE_KEYWORDS.contains(&word.as_str()),
        Token::Text(_) | Token::Number | Token::Mark(')' | ']' | '}') => true,
        Token::Mark(_) => false,
    }
}

fn node_module(module: &str) -> &str {
    module.strip_prefix("node:").unwrap_or(module)
}

/// The names bound to `fs` and to its read functions, or `None` for a module
/// that is not listed or an `fs` binding of a form not read here.
fn node_bindings(tokens: &[Token]) -> Option<(Vec<&str>, Vec<&str>)> {
    let mut modules = vec!["fs"];
    let mut functions = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        match name(Some(token)) {
            Some("import") => return None,
            Some("function") => functions.extend(name(tokens.get(at + 1))),
            Some("require") => {
                let (Some(Token::Text(module)), true) =
                    (tokens.get(at + 2), mark(tokens.get(at + 3), ')'))
                else {
                    return None;
                };
                let module = node_module(module);
                if !mark(tokens.get(at + 1), '(') || !NODE_MODULES.contains(&module) {
                    return None;
                }
                if module != "fs" || mark(tokens.get(at + 4), '.') {
                    continue;
                }
                // `const fs = require(..)` or `const { a, b } = require(..)`.
                if at < 2 || !mark(tokens.get(at - 1), '=') {
                    return None;
                }
                if let Some(binding) = name(tokens.get(at - 2)) {
                    modules.push(binding);
                    continue;
                }
                if !mark(tokens.get(at - 2), '}') {
                    return None;
                }
                for before in tokens[..at - 2].iter().rev() {
                    match before {
                        Token::Mark('{') => break,
                        Token::Mark(',') => {}
                        Token::Name(word) if NODE_FS.contains(&word.as_str()) => {
                            functions.push(word.as_str());
                        }
                        _ => return None,
                    }
                }
            }
            _ => {}
        }
    }
    Some((modules, functions))
}

/// Whether the `readFileSync` at `tokens[at]` cannot be given a `flag`, which
/// may empty the file first: it is called with a literal encoding or none, or
/// is only named where `require('fs')` is taken apart.
fn plain_read(tokens: &[Token], at: usize) -> bool {
    if mark(tokens.get(at + 1), '(') {
        let Some(given) = arguments(tokens, at + 1) else {
            return false;
        };
        return !given.iter().any(|one| mark(one.first(), '.'))
            && match given.as_slice() {
                [] | [_] => true,
                [_, how] => match how {
                    [Token::Text(_)] => true,
                    [Token::Mark('{'), Token::Name(key), Token::Mark(':'), Token::Text(_), Token::Mark('}')] => {
                        key == "encoding"
                    }
                    _ => false,
                },
                _ => false,
            };
    }
    let Some(end) = tokens[at..]
        .iter()
        .position(|token| !matches!(token, Token::Name(_) | Token::Mark(',')))
    else {
        return false;
    };
    mark(tokens.get(at + end), '}')
        && mark(tokens.get(at + end + 1), '=')
        && name(tokens.get(at + end + 2)) == Some("require")
}

pub(super) fn reads(tokens: &[Token]) -> bool {
    let Some((modules, functions)) = node_bindings(tokens) else {
        return false;
    };
    tokens.iter().enumerate().all(|(at, token)| {
        let previous = at.checked_sub(1).and_then(|before| tokens.get(before));
        let owner = at.checked_sub(2).and_then(|index| name(tokens.get(index)));
        let next = tokens.get(at + 1);
        if name(Some(token)) == Some("readFileSync") && !plain_read(tokens, at) {
            return false;
        }
        match token {
            Token::Mark('(') => !(mark(previous, ')') || mark(previous, ']')),
            // A member named by anything but a plain number is not judged.
            Token::Mark('[') if previous.is_some_and(value) || mark(previous, '.') => {
                next == Some(&Token::Number) && mark(tokens.get(at + 2), ']')
            }
            // Nor is a computed or quoted key, which can take one apart.
            Token::Mark(']') => !mark(next, ':'),
            Token::Text(_) => !(mark(next, ':') && (mark(previous, '{') || mark(previous, ','))),
            Token::Name(word) if mark(previous, '.') => {
                let word = word.as_str();
                let from_fs = owner.is_some_and(|owner| modules.contains(&owner))
                    || (mark(at.checked_sub(2).and_then(|i| tokens.get(i)), ')')
                        && matches!(at.checked_sub(3).and_then(|i| tokens.get(i)),
                            Some(Token::Text(module)) if node_module(module) == "fs"));
                if from_fs {
                    return NODE_FS.contains(&word);
                }
                if word == "write" {
                    return matches!(owner, Some("stdout" | "stderr"));
                }
                NODE_FS.contains(&word) || NODE_MEMBERS.contains(&word)
            }
            Token::Name(word) => {
                let word = word.as_str();
                if NODE_REFUSED.contains(&word) {
                    return false;
                }
                let object = matches!(word, "process" | "console")
                    || modules.contains(&word)
                    || NODE_MODULES.contains(&word);
                if object && !mark(next, '=') {
                    return mark(next, '.');
                }
                !mark(next, '(')
                    || NODE_KEYWORDS.contains(&word)
                    || NODE_CALLS.contains(&word)
                    || functions.contains(&word)
            }
            _ => true,
        }
    })
}
