//! A parameter or field annotated with a type, such as
//! `function hash(token: string): string {`, `fn sign(secret: &[u8])` or
//! `api_key: Optional[str] = None`. The text after the colon names a type,
//! not a value, so it carries no secret. Only known type names and wrappers
//! count: an unknown word after a colon could be the credential itself.

/// Type names a credential-named parameter or field is commonly given.
const BASE_TYPES: &[&str] = &[
    "string",
    "String",
    "str",
    "bytes",
    "bytearray",
    "number",
    "bigint",
    "boolean",
    "bool",
    "any",
    "unknown",
    "never",
    "null",
    "undefined",
    "None",
    "void",
    "object",
    "int",
    "float",
    "char",
    "u8",
    "u16",
    "u32",
    "u64",
    "u128",
    "usize",
    "i8",
    "i16",
    "i32",
    "i64",
    "i128",
    "isize",
    "Int",
    "Long",
    "Uint8Array",
    "ArrayBuffer",
    "Buffer",
    "ByteArray",
    "CharArray",
    "Data",
    "SecretStr",
    "SecretString",
    "SecretBytes",
];

/// Generic wrappers that take type arguments in `<...>` or `[...]`.
const WRAPPERS: &[&str] = &[
    "Option",
    "Optional",
    "Vec",
    "Box",
    "Arc",
    "Rc",
    "Cow",
    "Result",
    "Promise",
    "Array",
    "ReadonlyArray",
    "Readonly",
    "Partial",
    "Record",
    "Map",
    "Set",
    "HashMap",
    "BTreeMap",
    "List",
    "list",
    "Dict",
    "dict",
    "Tuple",
    "tuple",
    "Sequence",
    "Union",
    "Maybe",
    "Nullable",
];

/// Defaults that hold no secret: absent values, booleans and numbers.
const INERT_DEFAULTS: &[&str] = &[
    "None",
    "null",
    "undefined",
    "nil",
    "true",
    "false",
    "True",
    "False",
    "\"\"",
    "''",
];

/// Whether the assignment `matched`, followed on its line by `rest_of_line`,
/// is a parameter or field whose colon introduces a known type and which ends
/// there or with an inert default.
pub(crate) fn is_typed_parameter(matched: &str, rest_of_line: &str) -> bool {
    let Some(index) = matched.find([':', '=']) else {
        return false;
    };
    if matched.as_bytes()[index] != b':' {
        return false;
    }
    let text = format!("{}{rest_of_line}", &matched[index + 1..]);
    let Some(tail) = parse_type(text.trim_start(), 0) else {
        return false;
    };
    let tail = tail.trim_start();
    match tail.strip_prefix('=') {
        Some(default) if !default.starts_with(['=', '>']) => inert_default(default.trim_start()),
        _ => ends_annotation(tail),
    }
}

/// What may follow a complete annotation: the end of the line, the next
/// parameter or field, or the close of the list or body. A body opened right
/// after the type, such as a Swift computed property, may return a literal,
/// so it counts only while the rest of the line quotes nothing and holds no
/// word shaped like a generated key (`{ get }` passes, `{Kq7…}` does not).
fn ends_annotation(tail: &str) -> bool {
    if tail.starts_with('{') {
        return !quotes_text(tail) && !holds_value_word(tail);
    }
    closes(tail, &[')', ',', ';', '>', ']', '}'])
}

/// Whether `tail` is empty, or starts with one of `closers` and what follows
/// on the line reads as the rest of a declaration rather than a value.
///
/// A word that runs on past the closer, as in the YAML value `string;rest`,
/// is one value rather than a type and its end, and so is a word after the
/// closer and a space (`string; rest`), unless it continues the declaration:
/// another typed parameter, a modifier, a return type, a body or a comment.
/// Even then a quote, or a word that mixes letters and digits the way a
/// generated key does, keeps the finding.
fn closes(tail: &str, closers: &[char]) -> bool {
    if tail.is_empty() {
        return true;
    }
    if !tail.starts_with(closers) {
        return false;
    }
    let rest = tail.trim_start_matches(|c: char| {
        c.is_whitespace() || matches!(c, ')' | ',' | ';' | '>' | ']' | '}')
    });
    continues_declaration(rest) && !quotes_text(rest) && !holds_value_word(rest)
}

fn holds_value_word(text: &str) -> bool {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .any(value_shaped)
}

/// Whether `text` opens a quoted literal. An apostrophe that starts a Rust
/// lifetime (`&'a str`, `'static`) is not a quote: an identifier follows it
/// with no closing apostrophe. A character literal such as `'a'` still is.
fn quotes_text(text: &str) -> bool {
    if text.contains(['"', '`']) {
        return true;
    }
    text.match_indices('\'').any(|(index, _)| {
        let after = &text[index + 1..];
        let name = after
            .find(|c: char| !(c.is_alphanumeric() || c == '_'))
            .unwrap_or(after.len());
        let starts_identifier = after
            .chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_');
        !starts_identifier || after[name..].starts_with('\'')
    })
}

/// Keywords that open the next parameter or field of a declaration.
const MODIFIERS: [&str; 16] = [
    "private",
    "public",
    "protected",
    "readonly",
    "internal",
    "override",
    "static",
    "final",
    "val",
    "var",
    "let",
    "const",
    "mut",
    "ref",
    "in",
    "out",
];

/// What the rest of a declaration line may start with once a type has been
/// closed: nothing, a body, a comment, a return type, or the next parameter.
fn continues_declaration(rest: &str) -> bool {
    if rest.is_empty()
        || rest.starts_with(['{', '#', ':'])
        || ["//", "/*", "--", "->", "=>"]
            .iter()
            .any(|opener| rest.starts_with(opener))
    {
        return true;
    }
    let word_length = rest
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    let word = &rest[..word_length];
    !word.is_empty()
        && (MODIFIERS.contains(&word) || rest[word_length..].trim_start().starts_with([':', '?']))
}

/// A word that mixes letters and digits at a generated key's length.
fn value_shaped(word: &str) -> bool {
    word.len() >= 8
        && word.bytes().any(|byte| byte.is_ascii_digit())
        && word.bytes().any(|byte| byte.is_ascii_alphabetic())
}

fn inert_default(text: &str) -> bool {
    let word = INERT_DEFAULTS
        .iter()
        .find(|word| text.starts_with(**word))
        .map(|word| word.len())
        .or_else(|| {
            let digits = text
                .strip_prefix('-')
                .unwrap_or(text)
                .bytes()
                .take_while(|byte| byte.is_ascii_digit() || *byte == b'.')
                .count();
            (digits > 0).then(|| digits + usize::from(text.starts_with('-')))
        });
    word.is_some_and(|length| {
        let tail = text[length..].trim_start();
        closes(tail, &[')', ',', ';', '}'])
    })
}

/// Parses one type from the start of `text` and returns what follows it.
fn parse_type(text: &str, depth: usize) -> Option<&str> {
    if depth > 8 {
        return None;
    }
    let mut rest = parse_prefixes(text);
    rest = parse_atom(rest, depth)?;
    loop {
        if let Some(after) = rest.strip_prefix("[]") {
            rest = after;
        } else if let Some(after) = rest.strip_prefix('?') {
            rest = after;
        } else if let Some(after) = rest.trim_start().strip_prefix('|') {
            rest = parse_type(after.trim_start(), depth + 1)?;
        } else {
            return Some(rest);
        }
    }
}

/// Reference, lifetime and modifier prefixes: `&`, `&'a `, `&mut `, `*const `.
fn parse_prefixes(text: &str) -> &str {
    let mut rest = text;
    loop {
        if let Some(after) = rest.strip_prefix('&') {
            rest = after;
            if let Some(after) = rest.strip_prefix('\'') {
                let length = identifier_length(after);
                if length == 0 {
                    return rest;
                }
                rest = after[length..].trim_start();
            }
            continue;
        }
        if let Some(after) = ["mut ", "const ", "*const ", "*mut ", "readonly "]
            .iter()
            .find_map(|word| rest.strip_prefix(word))
        {
            rest = after.trim_start();
            continue;
        }
        return rest;
    }
}

fn parse_atom(text: &str, depth: usize) -> Option<&str> {
    if let Some(inner) = text.strip_prefix('[') {
        // A Rust slice or array: `[u8]`, `[u8; 32]`.
        let rest = parse_type(inner.trim_start(), depth + 1)?.trim_start();
        let rest = match rest.strip_prefix(';') {
            Some(length) => {
                let length = length.trim_start();
                let digits = length.bytes().take_while(u8::is_ascii_digit).count();
                if digits == 0 {
                    return None;
                }
                length[digits..].trim_start()
            }
            None => rest,
        };
        return rest.strip_prefix(']');
    }
    let length = identifier_length(text);
    let name = &text[..length];
    let rest = &text[length..];
    if BASE_TYPES.contains(&name) {
        return Some(rest);
    }
    if !WRAPPERS.contains(&name) {
        return None;
    }
    let (inner, close) = match rest.as_bytes().first() {
        Some(b'<') => (&rest[1..], '>'),
        Some(b'[') => (&rest[1..], ']'),
        _ => return None,
    };
    let mut rest = inner;
    loop {
        rest = parse_type(rest.trim_start(), depth + 1)?.trim_start();
        if let Some(after) = rest.strip_prefix(',') {
            rest = after;
            continue;
        }
        return rest.strip_prefix(close);
    }
}

fn identifier_length(text: &str) -> usize {
    text.bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        .count()
}
