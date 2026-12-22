//! Statement classification for the database adapter (GSB-T222).
//!
//! The broker reads every statement a box sends to a pinned database and
//! lends only reads. The rule is a closed one: a statement is a read when it
//! begins with a read keyword, names no write keyword anywhere, takes no row
//! lock, calls only functions on a short list of pure ones and uses only
//! ordinary operators. Everything else is held with the most specific class
//! the broker can name: drop, truncate, an unbounded delete or update, a
//! write, or unknown. Text the lexer cannot read whole is unknown.
//!
//! The upstream session also runs with read-only transactions by default,
//! and the statements that could turn that off are held, so a function the
//! list missed still cannot write a table.

/// What one statement does, as far as the broker can tell from its text.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum StatementClass {
    /// Reads rows or settings and nothing else.
    Read,
    /// Opens or ends a transaction without asking for writes.
    Transaction,
    /// Writes with a bound: an insert, or a delete or update with `WHERE`.
    Write,
    UnboundedWrite,
    Truncate,
    Drop,
    /// The broker cannot tell, so it holds.
    Unknown,
}

impl StatementClass {
    pub fn lends(self) -> bool {
        matches!(self, Self::Read | Self::Transaction)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Transaction => "transaction",
            Self::Write => "write",
            Self::UnboundedWrite => "unbounded_write",
            Self::Truncate => "truncate",
            Self::Drop => "drop",
            Self::Unknown => "unknown",
        }
    }
}

/// The class of `text`, which may hold several statements: the most
/// serious one wins, and text that is not UTF-8 or does not lex is unknown.
pub fn classify(text: &[u8]) -> StatementClass {
    let Ok(text) = std::str::from_utf8(text) else {
        return StatementClass::Unknown;
    };
    let Some(tokens) = lex(text) else {
        return StatementClass::Unknown;
    };
    tokens
        .split(|token| *token == Token::Punct(';'))
        .filter(|statement| !statement.is_empty())
        .map(statement_class)
        .max()
        .unwrap_or(StatementClass::Read)
}

#[derive(Debug, Eq, PartialEq)]
enum Token {
    /// A bare word, folded to lower case.
    Word(String),
    /// A double-quoted identifier, kept as written.
    Quoted,
    /// A string, number or `$n` parameter.
    Literal,
    Operator(String),
    Punct(char),
}

const READ_STARTS: &[&str] = &["select", "with", "table", "values", "show", "explain"];
const TRANSACTION_STARTS: &[&str] = &["begin", "start", "commit", "end", "rollback", "abort"];
const WRITE_WORDS: &[&str] = &[
    "insert", "update", "delete", "merge", "into", "create", "alter", "drop", "truncate", "grant",
    "revoke", "copy", "call", "do", "lock", "set", "reset", "analyze", "analyse", "vacuum",
    "refresh", "notify", "listen", "execute", "prepare", "write", "nextval", "setval",
];
const LOCKS: &[&str] = &["update", "share", "no", "key"];

/// Bare words that may stand before `(` without naming a function.
const SYNTAX: &[&str] = &[
    "select",
    "from",
    "where",
    "and",
    "or",
    "not",
    "in",
    "exists",
    "any",
    "all",
    "some",
    "as",
    "on",
    "join",
    "using",
    "lateral",
    "by",
    "having",
    "union",
    "intersect",
    "except",
    "values",
    "cast",
    "over",
    "filter",
    "within",
    "array",
    "row",
    "when",
    "then",
    "else",
    "case",
    "is",
    "distinct",
    "with",
    "recursive",
    "limit",
    "offset",
    "between",
    "like",
    "ilike",
    "similar",
    "to",
    "group",
    "order",
    "partition",
    "table",
    "extract",
];

/// Functions that read their arguments and nothing else.
const PURE_FUNCTIONS: &[&str] = &[
    "count",
    "sum",
    "avg",
    "min",
    "max",
    "coalesce",
    "nullif",
    "greatest",
    "least",
    "lower",
    "upper",
    "length",
    "char_length",
    "octet_length",
    "substring",
    "substr",
    "trim",
    "btrim",
    "ltrim",
    "rtrim",
    "replace",
    "concat",
    "concat_ws",
    "position",
    "strpos",
    "left",
    "right",
    "split_part",
    "starts_with",
    "round",
    "trunc",
    "floor",
    "ceil",
    "ceiling",
    "abs",
    "mod",
    "now",
    "date_trunc",
    "date_part",
    "age",
    "to_char",
    "to_date",
    "to_timestamp",
    "to_number",
    "array_agg",
    "string_agg",
    "json_agg",
    "jsonb_agg",
    "json_build_object",
    "jsonb_build_object",
    "json_object_agg",
    "jsonb_object_agg",
    "jsonb_array_length",
    "json_array_length",
    "row_number",
    "rank",
    "dense_rank",
    "lag",
    "lead",
    "first_value",
    "last_value",
    "bool_and",
    "bool_or",
    "every",
    "array_length",
    "cardinality",
    "unnest",
    "generate_series",
    "md5",
    "format",
    "version",
];

const OPERATORS: &[&str] = &[
    "=", "<>", "!=", "<", ">", "<=", ">=", "+", "-", "*", "/", "%", "||", "::", "~", "~*", "!~",
    "!~*", "->", "->>", "#>", "#>>", "@>", "<@", "?", "?|", "?&", "&&",
];

fn statement_class(tokens: &[Token]) -> StatementClass {
    let words = || {
        tokens.iter().filter_map(|token| match token {
            Token::Word(word) => Some(word.as_str()),
            _ => None,
        })
    };
    let Some(Token::Word(first)) = tokens.first() else {
        return StatementClass::Unknown;
    };
    let has = |wanted: &str| words().any(|word| word == wanted);
    match first.as_str() {
        "drop" => StatementClass::Drop,
        "truncate" => StatementClass::Truncate,
        "delete" | "update" if !has("where") => StatementClass::UnboundedWrite,
        "delete" | "update" | "insert" | "merge" => StatementClass::Write,
        first if TRANSACTION_STARTS.contains(&first) => {
            // `READ WRITE` and isolation levels are not plain: the first
            // would undo the session's read-only default.
            let plain = tokens.iter().skip(1).all(|token| {
                matches!(token, Token::Word(word) if matches!(
                    word.as_str(),
                    "transaction" | "work" | "read" | "only" | "and" | "chain"
                ))
            });
            if plain && (first != "start" || has("transaction")) {
                StatementClass::Transaction
            } else {
                StatementClass::Unknown
            }
        }
        first if READ_STARTS.contains(&first) => read_class(tokens, first),
        _ => StatementClass::Unknown,
    }
}

fn read_class(tokens: &[Token], first: &str) -> StatementClass {
    if first == "show" {
        return if tokens.len() == 2 && matches!(tokens[1], Token::Word(_)) {
            StatementClass::Read
        } else {
            StatementClass::Unknown
        };
    }
    for (index, token) in tokens.iter().enumerate() {
        let next = tokens.get(index + 1);
        match token {
            Token::Word(word) => {
                if WRITE_WORDS.contains(&word.as_str()) {
                    return if word == "update" && is_lock(tokens, index) {
                        StatementClass::Unknown
                    } else if matches!(
                        word.as_str(),
                        "insert" | "update" | "delete" | "merge" | "into"
                    ) {
                        StatementClass::Write
                    } else {
                        StatementClass::Unknown
                    };
                }
                if word == "for"
                    && matches!(next, Some(Token::Word(lock)) if LOCKS.contains(&lock.as_str()))
                {
                    return StatementClass::Unknown;
                }
                if word == "explain" && index > 0 {
                    return StatementClass::Unknown;
                }
                let calls = next == Some(&Token::Punct('('));
                let qualified = index > 0 && tokens[index - 1] == Token::Punct('.');
                if calls
                    && (qualified
                        || !(SYNTAX.contains(&word.as_str())
                            || PURE_FUNCTIONS.contains(&word.as_str())))
                {
                    return StatementClass::Unknown;
                }
            }
            Token::Quoted if next == Some(&Token::Punct('(')) => return StatementClass::Unknown,
            Token::Operator(operator) if !OPERATORS.contains(&operator.as_str()) => {
                return StatementClass::Unknown;
            }
            _ => {}
        }
    }
    StatementClass::Read
}

/// `FOR UPDATE` and its kin take row locks; `UPDATE` anywhere else writes.
fn is_lock(tokens: &[Token], index: usize) -> bool {
    index > 0 && matches!(&tokens[index - 1], Token::Word(word) if word == "for" || word == "no")
}

/// The most tokens one message is lexed into. A frame may be 8 MiB, and a
/// list of one-byte literals would otherwise hold millions of slots per
/// connection; a statement past this is unknown, so it is held.
const MAX_TOKENS: usize = 1 << 16;

/// The tokens of `text`, or `None` when a string, identifier or comment is
/// left open, a byte is one the lexer does not know, or there are more than
/// `MAX_TOKENS`.
fn lex(text: &str) -> Option<Vec<Token>> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        // Checked before the next byte is read, so a statement that ends
        // in whitespace or a comment at the limit still lexes; the token
        // past the limit is the one that fails.
        if tokens.len() > MAX_TOKENS {
            return None;
        }
        let byte = bytes[at];
        let rest = &text[at..];
        if byte.is_ascii_whitespace() {
            at += 1;
        } else if rest.starts_with("--") {
            // The server ends a line comment at a carriage return as well as
            // a line feed; stopping only at `\n` would hide what follows.
            at += rest.find(['\n', '\r']).unwrap_or(rest.len());
        } else if rest.starts_with("/*") {
            at += block_comment(rest)?;
        } else if byte == b'\'' {
            at += string(rest, false)?;
            tokens.push(Token::Literal);
        } else if (byte == b'e' || byte == b'E') && rest[1..].starts_with('\'') {
            at += 1 + string(&rest[1..], true)?;
            tokens.push(Token::Literal);
        } else if byte == b'"' {
            at += quoted(rest, b'"', false)?;
            tokens.push(Token::Quoted);
        } else if byte == b'$' {
            at += dollar(rest)?;
            tokens.push(Token::Literal);
        } else if byte.is_ascii_digit() {
            at += rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '_'))
                .unwrap_or(rest.len());
            tokens.push(Token::Literal);
        } else if byte.is_ascii_alphabetic() || byte == b'_' {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
                .unwrap_or(rest.len());
            tokens.push(Token::Word(rest[..end].to_ascii_lowercase()));
            at += end;
        } else if b"(),;.[]".contains(&byte) {
            tokens.push(Token::Punct(byte as char));
            at += 1;
        } else if b"+-*/<>=~!@#%^&|`?:".contains(&byte) {
            let end = rest
                .find(|c: char| !"+-*/<>=~!@#%^&|`?:".contains(c))
                .unwrap_or(rest.len());
            let operator = &rest[..end];
            if operator.contains("--") || operator.contains("/*") {
                return None;
            }
            tokens.push(Token::Operator(operator.to_string()));
            at += end;
        } else {
            return None;
        }
    }
    if tokens.len() > MAX_TOKENS {
        return None;
    }
    Some(tokens)
}

/// The length of the string at the start of `text`, with every part that
/// continues it. The server joins quoted parts separated only by whitespace
/// holding a line break into one string, and the first part's `E` governs
/// every part, so each is read with the same escapes. The server also lets a
/// line comment sit in that gap; rather than model where it does, a quote
/// after any comment in the gap leaves the statement unreadable.
fn string(text: &str, escapes: bool) -> Option<usize> {
    let mut end = quoted(text, b'\'', escapes)?;
    loop {
        let rest = &text[end..];
        let (gap, commented) = string_gap(rest)?;
        if !rest[gap..].starts_with('\'') {
            return Some(end);
        }
        if commented {
            return None;
        }
        if !rest[..gap].contains(['\n', '\r']) {
            return Some(end);
        }
        end += gap + quoted(&rest[gap..], b'\'', escapes)?;
    }
}

/// The whitespace and comments at the start of `text`: their length, and
/// whether any comment was among them.
fn string_gap(text: &str) -> Option<(usize, bool)> {
    let (mut at, mut commented) = (0, false);
    loop {
        let rest = &text[at..];
        if rest.starts_with(|c: char| c.is_ascii_whitespace()) {
            at += 1;
        } else if rest.starts_with("--") {
            commented = true;
            at += rest.find(['\n', '\r']).unwrap_or(rest.len());
        } else if rest.starts_with("/*") {
            commented = true;
            at += block_comment(rest)?;
        } else {
            return Some((at, commented));
        }
    }
}

/// The length of a nested `/* */` comment at the start of `text`.
fn block_comment(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let (mut depth, mut at) = (0usize, 0);
    while at + 1 < bytes.len() {
        match &bytes[at..at + 2] {
            b"/*" => {
                depth += 1;
                at += 2;
            }
            b"*/" => {
                depth -= 1;
                at += 2;
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => at += 1,
        }
    }
    None
}

/// The length of a string or identifier quoted by `quote`, where a doubled
/// quote stands for one and, with `escapes`, a backslash escapes a byte.
fn quoted(text: &str, quote: u8, escapes: bool) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut at = 1;
    while at < bytes.len() {
        if escapes && bytes[at] == b'\\' {
            at += 2;
        } else if bytes[at] == quote {
            if bytes.get(at + 1) == Some(&quote) {
                at += 2;
            } else {
                return Some(at + 1);
            }
        } else {
            at += 1;
        }
    }
    None
}

/// The length of a `$n` parameter or a `$tag$ ... $tag$` string.
fn dollar(text: &str) -> Option<usize> {
    let rest = &text[1..];
    let digits = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if digits > 0 {
        return Some(1 + digits);
    }
    let tag_end = rest.find('$')?;
    let tag = &rest[..tag_end];
    if !tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let delimiter = &text[..tag_end + 2];
    let body = &text[delimiter.len()..];
    let close = body.find(delimiter)?;
    Some(delimiter.len() + close + delimiter.len())
}

#[cfg(test)]
#[path = "database_statement_tests.rs"]
mod tests;
