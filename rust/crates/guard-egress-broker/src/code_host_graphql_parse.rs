//! The GraphQL reader behind the code-host checker (GSB-T088).
//!
//! The Rust twin of the tokenizer and parser in the full-task gateway's
//! `full_task_graphql.py`. It reads a document into operations, fields and
//! fragments, and any syntax it does not recognize is a rejection with the
//! same reason code the gateway gives.

use std::collections::BTreeMap;

use crate::code_host_graphql::Rejection;
use crate::code_host_value::Value;

const MAX_TOKENS: usize = 20_000;
const MAX_DEPTH: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Spread,
    Punct,
    Block,
    Str,
    Number,
    Name,
    End,
}

#[derive(Clone, Copy)]
pub(crate) struct Token<'a> {
    pub(crate) kind: Kind,
    pub(crate) text: &'a str,
}

/// Split a document into tokens by GraphQL's lexical grammar: ASCII
/// whitespace and commas between tokens, comments that end at CR or LF, and
/// block strings where only a backslash before three quotes is an escape.
pub(crate) fn tokenize(text: &str) -> Result<Vec<Token<'_>>, Rejection> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let start = at;
        let kind = match bytes[at] {
            b' ' | b'\t' | b'\r' | b'\n' => {
                while at < bytes.len() && matches!(bytes[at], b' ' | b'\t' | b'\r' | b'\n') {
                    at += 1;
                }
                None
            }
            b',' => {
                at += 1;
                None
            }
            b'#' => {
                while at < bytes.len() && !matches!(bytes[at], b'\n' | b'\r') {
                    at += 1;
                }
                None
            }
            b'.' if bytes[at..].starts_with(b"...") => {
                at += 3;
                Some(Kind::Spread)
            }
            b'!' | b'$' | b'&' | b'(' | b')' | b':' | b'=' | b'@' | b'[' | b']' | b'{' | b'|'
            | b'}' => {
                at += 1;
                Some(Kind::Punct)
            }
            b'"' => {
                let block = bytes[at..]
                    .starts_with(b"\"\"\"")
                    .then(|| block_end(bytes, at))
                    .flatten();
                match block {
                    Some(end) => {
                        at = end;
                        Some(Kind::Block)
                    }
                    None => {
                        at = string_end(bytes, at).ok_or("graphql-unparseable")?;
                        Some(Kind::Str)
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                at = number_end(bytes, at).ok_or("graphql-unparseable")?;
                Some(Kind::Number)
            }
            b'_' | b'A'..=b'Z' | b'a'..=b'z' => {
                at += 1;
                while at < bytes.len() && (bytes[at] == b'_' || bytes[at].is_ascii_alphanumeric()) {
                    at += 1;
                }
                Some(Kind::Name)
            }
            _ => return Err("graphql-unparseable"),
        };
        if let Some(kind) = kind {
            tokens.push(Token {
                kind,
                text: &text[start..at],
            });
            if tokens.len() > MAX_TOKENS {
                return Err("graphql-too-large");
            }
        }
    }
    Ok(tokens)
}

/// The end of a block string opened at `start`, or `None` if it never closes.
fn block_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut at = start + 3;
    while at < bytes.len() {
        if bytes[at..].starts_with(b"\\\"\"\"") {
            at += 4;
        } else if bytes[at..].starts_with(b"\"\"\"") {
            return Some(at + 3);
        } else {
            at += 1;
        }
    }
    None
}

/// The end of a quoted string opened at `start`. A line break ends nothing:
/// it makes the string invalid, as does a backslash before LF.
fn string_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut at = start + 1;
    while at < bytes.len() {
        match bytes[at] {
            b'"' => return Some(at + 1),
            b'\\' => {
                if at + 1 >= bytes.len() || bytes[at + 1] == b'\n' {
                    return None;
                }
                at += 2;
            }
            b'\n' | b'\r' => return None,
            _ => at += 1,
        }
    }
    None
}

/// The end of a number at `start`: an optional sign, digits, then a
/// fraction and an exponent only where each is complete.
fn number_end(bytes: &[u8], start: usize) -> Option<usize> {
    let digit = |at: usize| bytes.get(at).is_some_and(u8::is_ascii_digit);
    let digits = |mut at: usize| {
        while digit(at) {
            at += 1;
        }
        at
    };
    let mut at = start + usize::from(bytes[start] == b'-');
    if !digit(at) {
        return None;
    }
    at = digits(at);
    if bytes.get(at) == Some(&b'.') && digit(at + 1) {
        at = digits(at + 1);
    }
    if matches!(bytes.get(at), Some(b'e' | b'E')) {
        let sign = usize::from(matches!(bytes.get(at + 1), Some(b'+' | b'-')));
        if digit(at + 1 + sign) {
            at = digits(at + 1 + sign);
        }
    }
    Some(at)
}

#[derive(Debug)]
pub(crate) enum Selection {
    Field(Field),
    Spread(String),
    Inline(Option<String>, Vec<Selection>),
}

#[derive(Debug)]
pub(crate) struct Field {
    pub(crate) name: String,
    /// The response names this field by an alias, not by `name`.
    pub(crate) aliased: bool,
    pub(crate) args: Vec<(String, Value)>,
    pub(crate) selections: Option<Vec<Selection>>,
}

pub(crate) struct Operation {
    pub(crate) kind: String,
    pub(crate) name: String,
    pub(crate) defaults: Vec<(String, Value)>,
    pub(crate) selections: Vec<Selection>,
}

pub(crate) type Fragments = BTreeMap<String, (String, Vec<Selection>)>;

struct Parser<'a> {
    tokens: Vec<Token<'a>>,
    index: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Token<'a> {
        self.tokens.get(self.index).copied().unwrap_or(Token {
            kind: Kind::End,
            text: "",
        })
    }

    fn take(&mut self) -> Token<'a> {
        let token = self.peek();
        self.index += 1;
        token
    }

    fn expect(&mut self, text: &str) -> Result<(), Rejection> {
        if self.take().text == text {
            Ok(())
        } else {
            Err("graphql-unparseable")
        }
    }

    fn name(&mut self) -> Result<String, Rejection> {
        let token = self.take();
        if token.kind == Kind::Name {
            Ok(token.text.to_owned())
        } else {
            Err("graphql-unparseable")
        }
    }

    fn document(&mut self) -> Result<(Vec<Operation>, Fragments), Rejection> {
        let mut operations = Vec::new();
        let mut fragments = Fragments::new();
        while self.peek().kind != Kind::End {
            let token = self.peek();
            let is_name = token.kind == Kind::Name;
            if is_name && matches!(token.text, "query" | "mutation" | "subscription") {
                self.take();
                let name = self.name()?;
                let (defaults, selections) = self.operation_rest()?;
                operations.push(Operation {
                    kind: token.text.to_owned(),
                    name,
                    defaults,
                    selections,
                });
            } else if is_name && token.text == "fragment" {
                self.take();
                let label = self.name()?;
                if self.name()? != "on" {
                    return Err("graphql-unparseable");
                }
                let type_name = self.name()?;
                self.no_directives()?;
                if fragments.contains_key(&label) {
                    return Err("graphql-duplicate-fragment");
                }
                let selections = self.selection_set(0)?;
                fragments.insert(label, (type_name, selections));
            } else {
                return Err("graphql-anonymous-or-unsupported");
            }
        }
        Ok((operations, fragments))
    }

    /// Variable definitions (a default is checked like a variable) and the
    /// selection set.
    #[allow(clippy::type_complexity)]
    fn operation_rest(&mut self) -> Result<(Vec<(String, Value)>, Vec<Selection>), Rejection> {
        let mut defaults = Vec::new();
        if self.peek().text == "(" {
            self.take();
            while self.peek().text != ")" {
                self.expect("$")?;
                let label = self.name()?;
                self.expect(":")?;
                self.variable_type()?;
                if self.peek().text == "=" {
                    self.take();
                    let value = self.value(0)?;
                    Value::insert(&mut defaults, label, value);
                }
                self.no_directives()?;
                if self.peek().kind == Kind::End {
                    return Err("graphql-unparseable");
                }
            }
            self.take();
        }
        self.no_directives()?;
        Ok((defaults, self.selection_set(0)?))
    }

    fn variable_type(&mut self) -> Result<(), Rejection> {
        if self.peek().text == "[" {
            self.take();
            self.variable_type()?;
            self.expect("]")?;
        } else {
            self.name()?;
        }
        if self.peek().text == "!" {
            self.take();
        }
        Ok(())
    }

    fn no_directives(&self) -> Result<(), Rejection> {
        if self.peek().text == "@" {
            return Err("graphql-directive");
        }
        Ok(())
    }

    fn selection_set(&mut self, depth: usize) -> Result<Vec<Selection>, Rejection> {
        if depth > MAX_DEPTH {
            return Err("graphql-too-deep");
        }
        self.expect("{")?;
        let mut items = Vec::new();
        while self.peek().text != "}" {
            if self.peek().kind == Kind::End {
                return Err("graphql-unparseable");
            }
            items.push(self.selection(depth)?);
        }
        self.take();
        if items.is_empty() {
            return Err("graphql-unparseable");
        }
        Ok(items)
    }

    fn selection(&mut self, depth: usize) -> Result<Selection, Rejection> {
        if self.peek().kind == Kind::Spread {
            self.take();
            if self.peek().text == "on" {
                self.take();
                let type_name = self.name()?;
                self.no_directives()?;
                return Ok(Selection::Inline(
                    Some(type_name),
                    self.selection_set(depth + 1)?,
                ));
            }
            if self.peek().text == "{" {
                return Ok(Selection::Inline(None, self.selection_set(depth + 1)?));
            }
            let label = self.name()?;
            self.no_directives()?;
            return Ok(Selection::Spread(label));
        }
        let mut name = self.name()?;
        let aliased = self.peek().text == ":";
        if aliased {
            self.take();
            name = self.name()?;
        }
        let args = if self.peek().text == "(" {
            self.arguments()?
        } else {
            Vec::new()
        };
        self.no_directives()?;
        let selections = if self.peek().text == "{" {
            Some(self.selection_set(depth + 1)?)
        } else {
            None
        };
        Ok(Selection::Field(Field {
            name,
            aliased,
            args,
            selections,
        }))
    }

    fn arguments(&mut self) -> Result<Vec<(String, Value)>, Rejection> {
        self.expect("(")?;
        let mut found: Vec<(String, Value)> = Vec::new();
        while self.peek().text != ")" {
            let key = self.name()?;
            self.expect(":")?;
            if found.iter().any(|(name, _)| *name == key) {
                return Err("graphql-duplicate-argument");
            }
            let value = self.value(0)?;
            found.push((key, value));
        }
        self.take();
        Ok(found)
    }

    fn value(&mut self, depth: usize) -> Result<Value, Rejection> {
        if depth > MAX_DEPTH {
            return Err("graphql-too-deep");
        }
        let token = self.take();
        match token.text {
            "$" => return Ok(Value::Var(self.name()?)),
            "[" => {
                let mut items = Vec::new();
                while self.peek().text != "]" {
                    if self.peek().kind == Kind::End {
                        return Err("graphql-unparseable");
                    }
                    items.push(self.value(depth + 1)?);
                }
                self.take();
                return Ok(Value::List(items));
            }
            "{" => {
                let mut fields = Vec::new();
                while self.peek().text != "}" {
                    let key = self.name()?;
                    self.expect(":")?;
                    let value = self.value(depth + 1)?;
                    Value::insert(&mut fields, key, value);
                }
                self.take();
                return Ok(Value::Map(fields));
            }
            _ => {}
        }
        match token.kind {
            Kind::Block => Ok(Value::Str(token.text[3..token.text.len() - 3].to_owned())),
            Kind::Str => serde_json::from_str::<String>(token.text)
                .map(Value::Str)
                .map_err(|_| "graphql-unparseable"),
            Kind::Number => Ok(Value::Number(token.text.to_owned())),
            Kind::Name => Ok(match token.text {
                "true" => Value::Bool(true),
                "false" => Value::Bool(false),
                "null" => Value::Null,
                other => Value::Str(other.to_owned()),
            }),
            _ => Err("graphql-unparseable"),
        }
    }
}

/// Read a document into its operations and its fragments.
pub(crate) fn read(query: &str) -> Result<(Vec<Operation>, Fragments), Rejection> {
    Parser {
        tokens: tokenize(query)?,
        index: 0,
    }
    .document()
}
