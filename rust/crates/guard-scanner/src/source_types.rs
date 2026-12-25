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
const PATTERNS: [&str; 8] = ["[A-Z", "[a-z", "[0-9", "[^", "[\\w", "\\w", "\\S", "\\d"];

/// Whether a credential assignment match is a type, a comparison or a pattern.
pub(crate) fn is_type_or_pattern(matched: &str, preceding: &str, rest_of_line: &str) -> bool {
    let Some(index) = matched.find([':', '=']) else {
        return false;
    };
    let tail = &matched[index..];
    if tail.len() + rest_of_line.len() > 600 || tail.contains(['\r', '\n']) {
        return false;
    }
    let value = format!("{tail}{rest_of_line}");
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
    let Some((literal, after)) = compared[1..].split_once(quote) else {
        return false;
    };
    // Another piece of text may be joined to this one, or stand in for it.
    if after.trim_start().starts_with(['+', '.', '%', '\\']) || stands_in(after) {
        return false;
    }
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

/// Whether quoted text after a comparison is a value of its own, as in
/// `or 'text'` and `? name : "text"`, and not the other side of a comparison.
fn stands_in(after: &str) -> bool {
    let quotes = ['"', '\'', '`'];
    let mut rest = after;
    while let Some(open) = rest.find(quotes) {
        let before = rest[..open].trim_end_matches([' ', '(', ')', '\\']);
        let word = before
            .rsplit(|c: char| !c.is_ascii_alphanumeric())
            .next()
            .unwrap_or_default();
        if before.is_empty()
            || before.ends_with(['|', '?', '+', '&', '%', '.', ':'])
            || ["or", "and", "else"].contains(&word)
        {
            return true;
        }
        let quoted = &rest[open + 1..];
        let Some(close) = quoted.find(&rest[open..=open]) else {
            return true;
        };
        rest = &quoted[close + 1..];
    }
    false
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
pub(crate) fn spells_a_phrase(pattern: &str) -> bool {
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

/// The body of a quoted literal that is the whole value: only brackets, flags
/// and an ending may stand behind it.
fn whole_literal(quoted: &str) -> Option<&str> {
    let quote = quoted.chars().next()?;
    let (body, after) = quoted[1..].split_once(quote)?;
    let after = after.split(" #").next().unwrap_or(after);
    let after = after.split(" //").next().unwrap_or(after);
    let flags = after
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '.'))
        .all(|word| {
            word.is_empty()
                || word
                    .strip_prefix("re.")
                    .is_some_and(|flag| flag.bytes().all(|byte| byte.is_ascii_uppercase()))
                || ["unwrap", ".unwrap", "expect", ".expect"].contains(&word)
        });
    (flags && !after.contains(['"', '\'', '`', '+'])).then_some(body)
}

/// Whether a pattern written bare holds next to no text outside its sets.
fn few_letters_outside_sets(pattern: &str) -> bool {
    let (mut inside, mut letters) = (false, 0);
    let mut characters = pattern.chars().take_while(|c| !c.is_whitespace());
    while let Some(character) = characters.next() {
        match character {
            '\\' => {
                characters.next();
            }
            '[' => inside = true,
            ']' => inside = false,
            _ if !inside && character.is_ascii_alphanumeric() => letters += 1,
            _ => {}
        }
    }
    !inside && letters <= 6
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
        Some(pattern) => whole_literal(pattern).filter(|pattern| {
            // A capture alone may end a password; blanks before it do not.
            PATTERNS.iter().any(|mark| pattern.contains(mark))
                || pattern.contains("\\s") && pattern.contains("(.")
        }),
        None => ["(?P<", "(?<", "[A-Za-z", "[a-z", "[^"]
            .iter()
            .any(|open| assigned.starts_with(open) && few_letters_outside_sets(assigned))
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
