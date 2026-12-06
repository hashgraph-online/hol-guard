//! A run of backslashes and nothing else (`'\\\\'`).
//!
//! It is the start of a Windows network path, and also what escaping code
//! writes for one backslash: an escape table's key, `s.replace("\\", "\\\\")`,
//! `"\\\\" in text`. Names no host on its own, but a program can keep it in a
//! name, a list or a format argument and add the host later, where no literal
//! sits next to the join. So it is held everywhere except a few places that
//! only escape or match text and hand the value nowhere else: a dict entry, a
//! direct argument of a string method that edits or searches text, and an
//! operand of `in`, `==` or `!=`. Adding to it (`+` on either side) holds it
//! even there.

/// String methods whose arguments are text to find or put back, not paths.
const TEXT_METHODS: &[&str] = &[
    "replace",
    "split",
    "rsplit",
    "count",
    "find",
    "rfind",
    "index",
    "rindex",
    "startswith",
    "endswith",
    "strip",
    "lstrip",
    "rstrip",
    "partition",
    "rpartition",
    "removeprefix",
    "removesuffix",
];

/// A string of two or more backslashes and nothing else.
pub(super) fn bare_unc_prefix(value: &str) -> bool {
    value.len() >= 2 && value.bytes().all(|byte| byte == b'\\')
}

/// Whether a bare run of backslashes between `before` (all code before the
/// literal) and `after` (all code after it) only escapes or matches text.
pub(super) fn escapes_text(before: &str, after: &str) -> bool {
    let before = before.trim_end();
    let after = after.trim_start();
    if before.ends_with('+') || after.starts_with('+') {
        return false;
    }
    let open = innermost_open(before);
    dict_entry(before, after, open)
        || text_method_argument(before, after, open)
        || compared(before, after)
}

/// A key (`{'\\\\': …` or `, '\\\\': …`) or a value (`: '\\\\',` or
/// `: '\\\\'}`) of a dict literal, not a lambda's body.
fn dict_entry(before: &str, after: &str, open: Option<(usize, u8)>) -> bool {
    let Some((at, b'{')) = open else {
        return false;
    };
    if (before.ends_with('{') || before.ends_with(',')) && after.starts_with(':') {
        return true;
    }
    let Some(head) = before.strip_suffix(':') else {
        return false;
    };
    let entry_start = head[at + 1..]
        .rfind([',', '{'])
        .map_or(at + 1, |index| at + 1 + index + 1);
    (after.starts_with(',') || after.starts_with('}'))
        && !head[entry_start..]
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .any(|word| word == "lambda")
}

/// A direct argument of `.replace(`, `.split(` and the other text methods.
fn text_method_argument(before: &str, after: &str, open: Option<(usize, u8)>) -> bool {
    let Some((at, b'(')) = open else {
        return false;
    };
    if !(before.ends_with('(') || before.ends_with(','))
        || !(after.starts_with(',') || after.starts_with(')'))
    {
        return false;
    }
    let head = before[..at].trim_end();
    let name_start = head
        .char_indices()
        .rev()
        .take_while(|(_, c)| c.is_alphanumeric() || *c == '_')
        .last()
        .map_or(head.len(), |(index, _)| index);
    head[..name_start].ends_with('.') && TEXT_METHODS.contains(&&head[name_start..])
}

/// An operand of `in`, `not in`, `==` or `!=`.
fn compared(before: &str, after: &str) -> bool {
    let word_ends = |text: &str, word: &str| {
        text.strip_suffix(word)
            .is_some_and(|rest| !rest.ends_with(|c: char| c.is_alphanumeric() || c == '_'))
    };
    let word_starts = |text: &str, word: &str| {
        text.strip_prefix(word)
            .is_some_and(|rest| !rest.starts_with(|c: char| c.is_alphanumeric() || c == '_'))
    };
    before.ends_with("==")
        || before.ends_with("!=")
        || word_ends(before, "in")
        || after.starts_with("==")
        || after.starts_with("!=")
        || word_starts(after, "in")
        || after
            .strip_prefix("not")
            .is_some_and(|rest| word_starts(rest.trim_start(), "in"))
}

/// The byte offset and kind of the innermost bracket still open at the end
/// of `code`, skipping what quotes enclose.
fn innermost_open(code: &str) -> Option<(usize, u8)> {
    let bytes = code.as_bytes();
    let mut open: Vec<(usize, u8)> = Vec::new();
    let mut quote: Option<u8> = None;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        match quote {
            Some(_) if byte == b'\\' => index += 1,
            Some(q) if byte == q => quote = None,
            Some(_) => {}
            None => match byte {
                b'\'' | b'"' => quote = Some(byte),
                b'(' | b'[' | b'{' => open.push((index, byte)),
                b')' | b']' | b'}' => {
                    open.pop();
                }
                _ => {}
            },
        }
        index += 1;
    }
    open.last().copied()
}
