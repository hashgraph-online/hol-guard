//! Lines of source where a credential name stands for a place, not a value.
//!
//! `let credential = &request.auth.header;`, `use crate::credential::{Store,
//! Reader};`, `Kind::Token => "client_secret_basic",` and `const SECRET: &str =
//! "not-a-secret-value";` each match the credential assignment rule on a name
//! alone. A declaration can only spell a literal inside quotes, so a bare word
//! after `let x =` names a variable; `name::` is a path; `Kind::Name =>` is a
//! match arm. Without this, ordinary application source was withheld from the
//! agent that was asked to edit it.
//!
//! A quoted literal that is itself the value, a concatenation, a fallback, an
//! array of literals and a word shaped like a generated key stay findings.

use crate::code_cursor::{
    is_identifier_byte, is_identifier_start, text_ok, Cursor, Scan, MAX_EXPRESSION_BYTES,
};

/// Keywords that declare a name whose value is an expression.
const DECLARATIONS: [&str; 6] = ["let", "const", "var", "val", "static", "final"];

/// What may stand in front of a value without changing what it names.
const PREFIXES: [&str; 6] = ["&", "*", "mut ", "move ", "match ", "if "];

/// Types whose only literal is a string, as a constant is annotated with.
const TEXT_TYPES: [&str; 6] = ["&str", "&'static str", "str", "string", "String", "&[u8]"];

/// Whether a credential assignment match is a name in source code.
/// `preceding` is the text in front of the match, `flagged` says whether a line
/// holds a credential by the same rule.
pub(crate) fn is_source_name(
    matched: &str,
    preceding: &str,
    rest_of_line: &str,
    flagged: impl Fn(&str) -> bool,
) -> bool {
    let Some(index) = matched.find([':', '=']) else {
        return false;
    };
    let (key, tail) = matched.split_at(index);
    let mut value = String::with_capacity(tail.len() + rest_of_line.len());
    value.push_str(tail);
    value.push_str(rest_of_line);
    if value.len() > MAX_EXPRESSION_BYTES || value.contains(['\r', '\n']) {
        return false;
    }
    let before = preceding.rsplit(['\r', '\n']).next().unwrap_or_default();
    if let Some(path) = value.strip_prefix("::") {
        return is_path(path);
    }
    if let Some(arm) = value.strip_prefix("=>") {
        return !key.contains(['"', '\'']) && before.ends_with("::") && is_arm(arm);
    }
    if let Some(sentence) = value.strip_prefix(": ") {
        if is_sentence(key, before, sentence) {
            return true;
        }
    }
    if let Some(joined) = assigned_path(&value) {
        return is_path_join(joined);
    }
    if let Some(annotated) = value.strip_prefix(':') {
        if let Some(literal) = typed_literal(annotated) {
            return !flagged(&format!("{} = {literal}", key.trim()));
        }
    }
    let Some(assigned) = value.strip_prefix(['=', ':']) else {
        return false;
    };
    if assigned.starts_with(['=', '>']) {
        return false;
    }
    if value.starts_with('=') && declares(before) {
        return is_reference(assigned.trim_start(), true);
    }
    if value.starts_with(": ") && names_a_member(key, assigned.trim_start()) {
        return true;
    }
    assigned.starts_with(' ')
        && (assigned.trim_start().starts_with("self.") || assigned.trim_start().starts_with('&'))
        && is_reference(assigned.trim_start(), false)
}

/// Words that join a sentence, which a pass phrase of picked words has not.
const JOINS: [&str; 12] = [
    "is", "are", "was", "so", "and", "that", "which", "because", "for", "in", "of", "to",
];

/// `The folder name is a secret: the user's own note says so`: prose that calls
/// something a secret and goes on to say why. An answer that names its value
/// (`the password: …`) has no article in front of a sentence.
fn is_sentence(key: &str, before: &str, sentence: &str) -> bool {
    let named = ["secret", "credential", "credentials"].contains(&key.trim());
    let lead = before.trim_end().rsplit(' ').next().unwrap_or_default();
    let mut words = sentence.split(' ');
    let opens = words
        .next()
        .is_some_and(|word| ["the", "it", "a", "an", "this", "that", "its", "no"].contains(&word));
    let plain = |word: &str| !word.bytes().any(|byte| byte.is_ascii_digit()) && word.len() <= 16;
    named
        && before.ends_with(' ')
        && ["a", "not", "no"].contains(&lead)
        && opens
        && sentence.split(' ').count() >= 5
        && sentence
            .split(' ')
            .skip(1)
            .any(|word| JOINS.contains(&word))
        && sentence.split(' ').all(plain)
}

/// The value of `name: self.base / "tools"` or `name = self.base / "tools"`.
fn assigned_path(value: &str) -> Option<&str> {
    let assigned = value
        .strip_prefix(": ")
        .or_else(|| value.strip_prefix(" = "))
        .or_else(|| value.strip_prefix("= "))?;
    (assigned.starts_with("self.") && assigned.contains(" / \"")).then_some(assigned)
}

/// A folder joined from a member and short plain names.
fn is_path_join(joined: &str) -> bool {
    joined
        .trim_end()
        .trim_end_matches([',', ')', ';'])
        .split(" / ")
        .enumerate()
        .all(|(index, part)| {
            let name = part
                .strip_prefix('"')
                .and_then(|part| part.strip_suffix('"'));
            match name {
                Some(name) => {
                    index > 0
                        && text_ok(name.as_bytes())
                        && !crate::code_expression::spelled_word(name.as_bytes())
                        && name
                            .bytes()
                            .all(|byte| byte.is_ascii_lowercase() || b"_-.".contains(&byte))
                }
                None => {
                    part.bytes()
                        .all(|byte| is_identifier_byte(byte) || byte == b'.')
                        && plain_code(part)
                }
            }
        })
}

/// `{ apiToken: row.token }`: a member of an object that is itself named for a
/// credential, inside a line of code.
fn names_a_member(key: &str, value: &str) -> bool {
    let end = value
        .bytes()
        .position(|byte| !(is_identifier_byte(byte) || byte == b'.'))
        .unwrap_or(value.len());
    let (path, after) = value.split_at(end);
    let Some((owner, member)) = path.rsplit_once('.') else {
        return false;
    };
    let member = member.to_ascii_lowercase();
    !key.contains(['"', '\''])
        && !owner.is_empty()
        && !path.bytes().any(|byte| byte.is_ascii_digit())
        && ["token", "secret", "password", "key", "credential"]
            .iter()
            .any(|name| member.ends_with(name))
        && (after.starts_with(" }") || after.starts_with(',') || after.starts_with("?."))
}

/// Whether the text in front of a name ends in a declaring keyword. The name
/// itself may start before the match does.
fn declares(before: &str) -> bool {
    let start = before.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
    let Some(words) = start.strip_suffix([' ', '\t']) else {
        return false;
    };
    let words = words.trim_end();
    let words = words.strip_suffix(" mut").unwrap_or(words).trim_end();
    DECLARATIONS.iter().any(|keyword| {
        words.strip_suffix(keyword).is_some_and(|head| {
            head.is_empty() || head.ends_with(|c: char| b" \t;{(".contains(&(c as u8)))
        })
    })
}

/// The rest of a path after `name::`: `{Store, Reader};`, `Kind::Token,`.
fn is_path(path: &str) -> bool {
    path.starts_with(|c: char| c == '{' || c == '*' || c == '<' || c.is_ascii_alphabetic())
        && no_literal_value(path)
        && plain_code(path.trim_start_matches(['{', '*', '<']))
}

/// What a match arm answers with: code, or a label of plain words.
fn is_arm(arm: &str) -> bool {
    let arm = arm.trim();
    match crate::code_expression::leading_literal(arm.as_bytes()) {
        Some(literal) => {
            literal.len() <= 40
                && text_ok(literal)
                && literal
                    .iter()
                    .all(|byte| byte.is_ascii_lowercase() || b"_-. ".contains(byte))
                && !crate::code_expression::spelled_word(literal)
                && arm[literal.len() + 1..]
                    .trim_start_matches(['"', '\'', ','])
                    .is_empty()
        }
        None => no_literal_value(arm) && plain_code(arm),
    }
}

/// The literal of `&str = "…"` after a name's colon.
fn typed_literal(annotated: &str) -> Option<&str> {
    let annotated = annotated.trim_start();
    TEXT_TYPES.iter().find_map(|name| {
        let literal = annotated.strip_prefix(name)?.trim_start();
        let literal = literal.strip_prefix('=')?.trim_start();
        let literal = literal.strip_prefix('b').unwrap_or(literal);
        literal.starts_with(['"', '\'']).then_some(literal)
    })
}

/// Whether `value` names a variable, a field or a call. A bare word is a name
/// only in a declaration, where a literal has to be quoted.
fn is_reference(value: &str, declared: bool) -> bool {
    if declared && value.starts_with('|') {
        return no_literal_value(value);
    }
    if declared && value.starts_with('[') {
        return is_fill(value);
    }
    let mut name = value;
    let mut borrowed = false;
    while let Some(next) = PREFIXES.iter().find_map(|prefix| name.strip_prefix(prefix)) {
        borrowed |= name.starts_with('&');
        name = next.trim_start();
    }
    if !name.bytes().next().is_some_and(is_identifier_start) || name.starts_with('$') {
        return false;
    }
    let end = name
        .bytes()
        .position(|byte| !is_identifier_byte(byte))
        .unwrap_or(name.len());
    let (word, after) = name.split_at(end);
    let member = after.starts_with(['.', '[', '(']) || after.starts_with("::");
    let closed = after.trim_start().is_empty() || after.starts_with([';', ',', ')']);
    let opens = after.starts_with('?')
        || [" {", " ==", " !=", " &&", " ||", " as "]
            .iter()
            .any(|operator| after.starts_with(operator));
    let shape = if declared {
        // A word alone on a line that ends without a `;` may be a note.
        member
            || opens
            || closed && (after.starts_with(';') || !word.bytes().any(|b| b.is_ascii_digit()))
    } else {
        member || borrowed && closed
    };
    shape && no_literal_value(name) && plain_code(name)
}

/// `[7; 32]`, one number repeated.
fn is_fill(value: &str) -> bool {
    value[1..].split_once(';').is_some_and(|(number, count)| {
        number.len() <= 6
            && number.starts_with(|c: char| c.is_ascii_digit())
            && no_literal_value(count)
            && plain_code(count.trim_start().trim_end_matches([']', ';', ')', '.']))
    })
}

/// Whether the code holds no quoted text. A literal may be a value, a fallback
/// or a piece of a concatenation, and the code expression reader judges those.
/// A dash between two words is a slug, not a subtraction.
fn no_literal_value(code: &str) -> bool {
    let code = code.split(" //").next().unwrap_or(code);
    let slug = code.as_bytes().windows(3).any(|bytes| {
        bytes[1] == b'-' && bytes[0].is_ascii_alphanumeric() && bytes[2].is_ascii_alphanumeric()
    });
    !slug && !code.contains(['"', '\'', '`'])
}

/// Whether the cursor reads `code` to the end of its statement and no word in
/// it is shaped like a generated key.
fn plain_code(code: &str) -> bool {
    let mut cursor = Cursor::new(code);
    if cursor.scan(None, 1) == Scan::Fail {
        return false;
    }
    code[..cursor.at.min(code.len())]
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .all(|word| {
            !generated(word.as_bytes()) && !crate::code_expression::spelled_word(word.as_bytes())
        })
}

/// A word that mixes both letter cases with digits, or runs long with digits.
pub(crate) fn generated(word: &[u8]) -> bool {
    let digits = word.iter().filter(|byte| byte.is_ascii_digit()).count();
    let upper = word.iter().any(u8::is_ascii_uppercase);
    let lower = word.iter().any(u8::is_ascii_lowercase);
    word.len() >= 8 && digits > 0 && (upper && lower || digits >= 4)
}

#[cfg(test)]
#[path = "source_syntax_tests.rs"]
mod tests;
