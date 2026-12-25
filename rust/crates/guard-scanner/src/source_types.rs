//! A credential name followed by its type, a comparison or a pattern.
//!
//! `fn sign(secret: &[u8], body: &str)`, `def call(token: Token) -> None:`,
//! `api_key: Optional[str] = None`, `token == "--quiet"` and
//! `TOKEN = re.compile(r"[A-Za-z0-9_-]{20,}")` say what a credential is or how
//! one is found, never which one. A default or a constant spelled in quotes is
//! a value and stays a finding, as is a word after `:` in a settings file.

use crate::source_syntax::generated;

/// Types that no settings file writes as a value next to a bracket.
const TYPE_NAMES: [&str; 14] = [
    "str", "string", "String", "bytes", "bool", "boolean", "number", "int", "u8", "u32", "u64",
    "usize", "Path", "PathBuf",
];

/// Marks that only a pattern holds. A password with one of these in it is
/// still caught by the shape of its words.
const PATTERNS: [&str; 9] = [
    "[A-Z", "[a-z", "[0-9", "[^", "[\\w", "(?", "\\s", "\\w", "\\b",
];

/// Whether a credential assignment match is a type, a comparison or a pattern.
pub(crate) fn is_type_or_pattern(matched: &str, preceding: &str, rest_of_line: &str) -> bool {
    let Some(index) = matched.find([':', '=']) else {
        return false;
    };
    let mut value = String::with_capacity(matched.len() - index + rest_of_line.len());
    value.push_str(&matched[index..]);
    value.push_str(rest_of_line);
    if value.len() > 600 || value.contains(['\r', '\n']) {
        return false;
    }
    let quoted_key = matched[..index].contains(['"', '\'']);
    if let Some(compared) = value
        .strip_prefix("===")
        .or_else(|| value.strip_prefix("=="))
    {
        return !quoted_key && is_mark_or_kind(compared, preceding);
    }
    if let Some(typed) = value.strip_prefix(':') {
        return !quoted_key && is_type(typed.trim_start());
    }
    value
        .strip_prefix('=')
        .is_some_and(|assigned| is_pattern(assigned.trim_start(), assigned.starts_with(' ')))
}

/// `== "--quiet"`, `=== '*'`, and `typeof token === "string"`.
fn is_mark_or_kind(compared: &str, preceding: &str) -> bool {
    let compared = compared.trim_start();
    let Some(quote) = compared.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
        return false;
    };
    let Some(literal) = compared[1..].split(quote).next() else {
        return false;
    };
    let words =
        preceding.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || "_.$".contains(c));
    if literal == "string" && words.trim_end().ends_with("typeof") {
        return true;
    }
    let plain = literal
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || b"-=.,?*>&/|()[]{}:;".contains(&byte));
    plain && literal.len() <= 16 && literal.starts_with(|c: char| c.is_ascii_punctuation())
}

/// A type and what may follow one: the end of the parameters, the next
/// parameter, or a default of nothing.
fn is_type(typed: &str) -> bool {
    let reference = typed.starts_with('&');
    let named = typed.trim_start_matches(['&', '[', ' ']);
    let end = named
        .bytes()
        .position(|byte| !(byte.is_ascii_alphanumeric() || b"_:.".contains(&byte)))
        .unwrap_or(named.len());
    let name = named[..end].trim_end_matches(':');
    let known = TYPE_NAMES.contains(&name);
    let class = name.starts_with(|c: char| c.is_ascii_uppercase())
        && name.bytes().any(|byte| byte.is_ascii_lowercase())
        && !name.bytes().any(|byte| byte.is_ascii_digit());
    let callable = named
        .strip_prefix("impl Fn")
        .or_else(|| named.strip_prefix("dyn Fn"));
    if let Some(rest) = callable {
        return rest.contains('(') && !rest.contains(['"', '\'']);
    }
    if !(known || class) {
        return false;
    }
    let after = named[name.len()..].trim_start_matches([']', '>']);
    // `Option<String>`, `Optional[str]` and `(String, u64)` hold more names.
    let (inner, after) = match after.find([']', '>']) {
        Some(close) if after.starts_with(['[', '<']) => (
            &after[1..close],
            after[close..].trim_start_matches([']', '>']),
        ),
        _ => ("", after),
    };
    let inner_ok = inner
        .bytes()
        .all(|byte| byte.is_ascii_alphabetic() || b"_:.,&<[ |".contains(&byte));
    let next_parameter = after.strip_prefix(", ").is_some_and(|next| {
        let name = next.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
        name.len() < next.len() && name.starts_with(':')
    });
    let ends = [" = None", " = null", " | None"];
    let closes = after.strip_prefix(')').is_some_and(|rest| {
        [" ->", ":", " {", " =>"]
            .iter()
            .any(|end| rest.starts_with(end))
    });
    let ended = after
        .strip_prefix(')')
        .is_some_and(|rest| rest.trim_end().is_empty() || rest.starts_with([',', ';']));
    inner_ok
        && !after.contains(['"', '\''])
        && if known || reference || !inner.is_empty() {
            next_parameter || closes || ended || ends.iter().any(|end| after.starts_with(end))
        } else {
            closes || after.starts_with(" = None")
        }
}

/// Whether a pattern spells out fixed text: three plain words in a row, or a
/// long word that mixes letters and digits. `PASSWORD = re.compile(r"(?i)…")`
/// around a pass phrase still holds that pass phrase.
fn spells_a_phrase(pattern: &str) -> bool {
    let mut run = 0;
    let mut rest = pattern;
    while !rest.is_empty() {
        let end = rest
            .find(|c: char| !c.is_ascii_alphanumeric())
            .unwrap_or(rest.len());
        let (word, after) = rest.split_at(end);
        let digits = word.bytes().any(|byte| byte.is_ascii_digit());
        let letters = word.bytes().filter(u8::is_ascii_alphabetic).count();
        if digits && letters >= 4 && word.len() >= 8 {
            return true;
        }
        run = if letters >= 3 { run + 1 } else { 0 };
        if run >= 3 {
            return true;
        }
        let mut characters = after.chars();
        let joined = matches!(characters.next(), Some(' ' | '-' | '_' | '.'))
            && characters
                .clone()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        if !joined {
            run = 0;
        }
        rest = characters.as_str();
    }
    false
}

/// A regular expression, raw or handed to its compiler, or one written bare
/// after the name it looks for (`token=[A-Za-z0-9]+`).
fn is_pattern(assigned: &str, spaced: bool) -> bool {
    let code = ["re.compile(", "Regex::new("]
        .iter()
        .find_map(|call| assigned.strip_prefix(call));
    let raw = code.unwrap_or(assigned).trim_start();
    let raw = raw
        .strip_prefix("rb")
        .or_else(|| raw.strip_prefix("br"))
        .or_else(|| raw.strip_prefix('r'))
        .map(|raw| raw.trim_start_matches('#'));
    let pattern = match raw.filter(|raw| spaced && raw.starts_with(['"', '\''])) {
        Some(pattern) => PATTERNS
            .iter()
            .any(|mark| pattern.contains(mark))
            .then_some(pattern),
        None => ["(?P<", "(?<", "[A-Za-z", "[a-z", "[^"]
            .iter()
            .any(|open| assigned.starts_with(open))
            .then_some(assigned),
    };
    pattern.is_some_and(|pattern| {
        !spells_a_phrase(pattern)
            && pattern
                .split(|c: char| !c.is_ascii_alphanumeric())
                .all(|word| !generated(word.as_bytes()) && word.len() < 24)
    })
}

#[cfg(test)]
#[path = "source_types_tests.rs"]
mod tests;
