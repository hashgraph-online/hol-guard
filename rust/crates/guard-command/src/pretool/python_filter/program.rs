//! Whether the source of a `python3 -c` program only computes and prints.
//!
//! The program is split into words and marks with every string literal and
//! comment set aside, except the expressions an f-string evaluates. Imports
//! must name a module from [`super::names`], each imported module may only be
//! used as `module.attribute` with an allowed attribute, and no word may name
//! a builtin that opens a file, reads the terminal, starts a pager or reaches
//! another object's internals.

use super::names;
use std::collections::HashSet;

#[derive(Debug, PartialEq)]
pub(super) enum Token {
    Word(String),
    Number(String),
    Mark(char),
    Text(Literal),
    /// An edge of an f-string's replacement field.
    Field,
    End,
}

/// A string literal as the source spells it between its quotes.
#[derive(Debug, PartialEq)]
pub(super) struct Literal {
    pub(super) source: String,
    /// Python reads exactly `source`: the literal is no bytes, template or
    /// f-string and holds no backslash.
    pub(super) exact: bool,
}

/// Builtins and attribute names that open files, evaluate text, read the
/// terminal, start a pager, or reach an object's namespace or frame. String
/// formatting is here too: a replacement field such as `{0.attr[key]}` walks
/// attributes, and string literals are not screened as code.
const BANNED: &[&str] = &[
    "Formatter",
    "attrgetter",
    "breakpoint",
    "builtins",
    "compile",
    "copyright",
    "credits",
    "delattr",
    "dir",
    "eval",
    "exec",
    "execfile",
    "file",
    "format",
    "format_map",
    "getattr",
    "globals",
    "help",
    "input",
    "license",
    "locals",
    "memoryview",
    "methodcaller",
    "modules",
    "open",
    "raw_input",
    "reload",
    "setattr",
    "type",
    "vars",
    "vformat",
];

/// Attribute prefixes of generator, coroutine, frame, traceback and code
/// objects, which lead back to a module namespace without a dunder.
const INTERNAL_PREFIXES: &[&str] = &["ag_", "co_", "cr_", "f_", "gi_", "tb_"];

const STRING_PREFIXES: &[&str] = &["b", "br", "f", "fr", "r", "rb", "rf", "rt", "t", "tr", "u"];

/// Whether `program` only computes over its input and prints the result.
pub(super) fn screened(program: &str) -> bool {
    if !program.is_ascii()
        || program.contains(['\0', '\x0c'])
        || program.contains("__")
        || program.contains("coding")
    {
        return false;
    }
    let Some(tokens) = lex(program) else {
        return false;
    };
    words_allowed(&tokens, false) && imports_allowed(&tokens, false)
}

pub(super) fn lex(source: &str) -> Option<Vec<Token>> {
    let chars: Vec<char> = source.chars().collect();
    let mut tokens = Vec::new();
    let mut index = 0;
    while let Some(&character) = chars.get(index) {
        match character {
            // CPython treats bare CR as a physical line ending too. A comment
            // must not conceal a following import across a CR-only boundary.
            '#' => {
                while chars.get(index).is_some_and(|c| !matches!(*c, '\n' | '\r')) {
                    index += 1;
                }
            }
            '\n' | '\r' | ';' => {
                tokens.push(Token::End);
                index += 1;
            }
            '\\' if chars.get(index + 1) == Some(&'\n') => index += 2,
            '\\' => return None,
            '\'' | '"' => index = string(&chars, index, "", &mut tokens)?,
            c if c.is_ascii_whitespace() => index += 1,
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = index;
                while chars
                    .get(index)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
                {
                    index += 1;
                }
                let word: String = chars[start..index].iter().collect();
                let lower = word.to_ascii_lowercase();
                if matches!(chars.get(index), Some('\'' | '"'))
                    && STRING_PREFIXES.contains(&lower.as_str())
                {
                    index = string(&chars, index, &lower, &mut tokens)?;
                } else {
                    tokens.push(Token::Word(word));
                }
            }
            c if c.is_ascii_digit() => {
                let start = index;
                while chars
                    .get(index)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
                {
                    index += 1;
                }
                tokens.push(Token::Number(chars[start..index].iter().collect()));
            }
            c => {
                tokens.push(Token::Mark(c));
                index += 1;
            }
        }
    }
    Some(tokens)
}

/// Skips the string literal that opens at `start`. An f-string's replacement
/// fields are lexed as code.
fn string(chars: &[char], start: usize, prefix: &str, tokens: &mut Vec<Token>) -> Option<usize> {
    let formatted = prefix.contains(['f', 't']);
    let quote = chars[start];
    let triple = tripled(chars, start);
    let opened = start + if triple { 3 } else { 1 };
    let mut index = opened;
    loop {
        let character = *chars.get(index)?;
        let next = chars.get(index + 1);
        match character {
            '\n' if !triple => return None,
            // `f"\{name}"` prints a backslash and then opens a field.
            '\\' if formatted && matches!(next, Some('{' | '}')) => return None,
            '\\' => index += 2,
            c if c == quote && (!triple || tripled(chars, index)) => {
                let source: String = chars[opened..index].iter().collect();
                let exact = matches!(prefix, "" | "r" | "u") && !source.contains('\\');
                tokens.push(Token::Text(Literal { source, exact }));
                return Some(index + if triple { 3 } else { 1 });
            }
            '{' | '}' if formatted && next == Some(&character) => index += 2,
            '{' if formatted => {
                let (code, after) = field(chars, index + 1, quote, triple)?;
                tokens.push(Token::Field);
                tokens.extend(lex(&code)?);
                tokens.push(Token::Field);
                index = after;
            }
            '}' if formatted => return None,
            _ => index += 1,
        }
    }
}

/// Whether three equal characters stand at `index`.
fn tripled(chars: &[char], index: usize) -> bool {
    let first = chars.get(index);
    first.is_some() && chars.get(index + 1) == first && chars.get(index + 2) == first
}

/// The code of the replacement field that starts at `index`, and the index
/// after its closing brace. Python reads the part after a top-level `:` as
/// text in which only `{` and `}` mean anything, so a `#` there hides nothing
/// and a quote opens no string: `f"{x:#{open(p)}}"` still opens `p`. Such a
/// `#` is dropped, and any spelling in which code and text could be mistaken
/// for each other has no answer.
fn field(chars: &[char], start: usize, quote: char, triple: bool) -> Option<(String, usize)> {
    /// What the innermost open brace or bracket holds.
    enum Inside {
        Bracket(char),
        Code,
        Format,
    }
    let mut code = String::new();
    let mut open = vec![Inside::Code];
    let mut inner: Option<char> = None;
    let mut index = start;
    loop {
        let character = *chars.get(index)?;
        if character == '\\' || character == quote {
            return None;
        }
        if let Some(delimiter) = inner {
            if character == '\n' && !triple {
                return None;
            }
            if character == delimiter {
                inner = None;
            }
            code.push(character);
            index += 1;
            continue;
        }
        let format = matches!(open.last(), Some(Inside::Format));
        match character {
            '\'' | '"' if format || tripled(chars, index) => return None,
            '\'' | '"' => inner = Some(character),
            '\n' if format && !triple => return None,
            '#' if !format => return None,
            '{' if format => open.push(Inside::Code),
            '(' if !format => open.push(Inside::Bracket(')')),
            '[' if !format => open.push(Inside::Bracket(']')),
            '{' => open.push(Inside::Bracket('}')),
            ')' | ']' if !format => {
                let Some(Inside::Bracket(close)) = open.pop() else {
                    return None;
                };
                if close != character {
                    return None;
                }
            }
            '}' => match open.pop()? {
                Inside::Bracket(close) if close != '}' => return None,
                _ if open.is_empty() => return Some((code, index + 1)),
                _ => {}
            },
            ':' if matches!(open.last(), Some(Inside::Code)) => {
                open.pop();
                open.push(Inside::Format);
            }
            _ => {}
        }
        code.push(if character == '#' { ' ' } else { character });
        index += 1;
    }
}

pub(super) fn word(tokens: &[Token], index: usize) -> Option<&str> {
    match tokens.get(index) {
        Some(Token::Word(word)) => Some(word),
        _ => None,
    }
}

pub(super) fn mark(tokens: &[Token], index: usize, expected: char) -> bool {
    tokens.get(index) == Some(&Token::Mark(expected))
}

/// `opens` leaves `open` to a caller that reads what each call opens.
pub(super) fn words_allowed(tokens: &[Token], opens: bool) -> bool {
    tokens.iter().enumerate().all(|(index, token)| {
        let Token::Word(name) = token else {
            return true;
        };
        let attribute = index > 0 && mark(tokens, index - 1, '.');
        if attribute
            && (name.starts_with('_')
                || INTERNAL_PREFIXES
                    .iter()
                    .any(|prefix| name.starts_with(prefix)))
        {
            return false;
        }
        if !BANNED.contains(&name.as_str()) || (opens && name == "open") {
            return true;
        }
        // `re.compile` builds a pattern, and `print(..., file=sys.stderr)`
        // names the stream to print to.
        (name == "compile" && attribute && index >= 2 && word(tokens, index - 2) == Some("re"))
            || (name == "file" && mark(tokens, index + 1, '=') && !mark(tokens, index + 2, '='))
    })
}

fn statement_start(tokens: &[Token], index: usize) -> bool {
    index == 0 || matches!(tokens.get(index - 1), Some(Token::End | Token::Mark(':')))
}

fn statement_end(tokens: &[Token], index: usize) -> bool {
    matches!(tokens.get(index), None | Some(Token::End))
}

/// Every import names an allowed module plainly, and every later use of an
/// imported module reads one allowed attribute from it.
/// `paths` also takes `pathlib` for its `Path`, for a caller that reads what
/// each `Path` names.
pub(super) fn imports_allowed(tokens: &[Token], paths: bool) -> bool {
    let importable = |module: &str| names::importable(module) || (paths && module == "pathlib");
    let attribute_allowed = |module: &str, name: &str| {
        names::attribute_allowed(module, name) || (paths && module == "pathlib" && name == "Path")
    };
    let mut imported = HashSet::new();
    let mut statements = HashSet::new();
    let mut index = 0;
    while index < tokens.len() {
        let is_import = word(tokens, index) == Some("import") && statement_start(tokens, index);
        let is_from = word(tokens, index) == Some("from")
            && statement_start(tokens, index)
            && word(tokens, index + 2) == Some("import");
        if is_import {
            let start = index;
            index += 1;
            loop {
                let Some(module) = word(tokens, index).filter(|module| importable(module)) else {
                    return false;
                };
                imported.insert(module.to_owned());
                index += 1;
                if mark(tokens, index, ',') {
                    index += 1;
                } else if statement_end(tokens, index) {
                    break;
                } else {
                    return false;
                }
            }
            statements.extend(start..index);
        } else if is_from {
            let start = index;
            let Some(module) = word(tokens, index + 1).filter(|module| importable(module)) else {
                return false;
            };
            index += 3;
            let grouped = mark(tokens, index, '(');
            index += usize::from(grouped);
            loop {
                while grouped && tokens.get(index) == Some(&Token::End) {
                    index += 1;
                }
                if grouped && mark(tokens, index, ')') {
                    index += 1;
                    break;
                }
                let Some(name) = word(tokens, index) else {
                    return false;
                };
                if !attribute_allowed(module, name) {
                    return false;
                }
                index += 1;
                while grouped && tokens.get(index) == Some(&Token::End) {
                    index += 1;
                }
                if mark(tokens, index, ',') {
                    index += 1;
                } else if grouped && mark(tokens, index, ')') {
                    index += 1;
                    break;
                } else if !grouped && statement_end(tokens, index) {
                    break;
                } else {
                    return false;
                }
            }
            if !statement_end(tokens, index) {
                return false;
            }
            statements.extend(start..index);
        } else {
            index += 1;
        }
    }
    tokens.iter().enumerate().all(|(index, token)| {
        let Token::Word(name) = token else {
            return true;
        };
        if statements.contains(&index) {
            return true;
        }
        if name == "import" {
            return false;
        }
        if !imported.contains(name) || (index > 0 && mark(tokens, index - 1, '.')) {
            return true;
        }
        mark(tokens, index + 1, '.')
            && word(tokens, index + 2).is_some_and(|attribute| attribute_allowed(name, attribute))
    })
}
