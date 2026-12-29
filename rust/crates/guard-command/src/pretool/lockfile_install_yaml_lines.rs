//! Which lines of a pnpm lockfile can hold a key.
//!
//! The lockfile scan reads one line at a time, so text inside a value of
//! several lines must never pass for a key. pnpm writes every value on the
//! line of its key, apart from literal text under a `|` header, and any other
//! layout is refused here instead of followed.

/// Whether a key can start on `line`, rather than more of a value begun above.
/// `None` is a line whose value may run on where its indentation cannot show
/// it. `parent` holds the indent that a running value has to stay deeper than.
pub(super) fn starts_a_key(line: &str, parent: &mut Option<usize>) -> Option<bool> {
    let trimmed = line.trim();
    let indent = line.len() - line.trim_start().len();
    if trimmed.is_empty() || parent.is_some_and(|parent| indent > parent) {
        return Some(false);
    }
    if trimmed.starts_with('#') || trimmed == "---" {
        *parent = None;
        return Some(false);
    }
    let item = trimmed.strip_prefix("- ").map(str::trim_start);
    let (value, keyed) = match key_value(item.unwrap_or(trimmed))? {
        // A list of mappings is not a layout pnpm writes.
        (Some(_), _) if item.is_some() => return None,
        (Some(_), value) => (value, true),
        (None, value) => (value, false),
    };
    if value.is_empty() {
        *parent = None;
        return keyed.then_some(true);
    }
    if !ends_on_its_line(value, keyed) {
        return None;
    }
    *parent = if keyed || item.is_some() {
        Some(indent)
    } else {
        // A value on its own line, level with the lines after it.
        indent.checked_sub(1)
    };
    Some(true)
}

/// The key and value on a line, or no key when it holds a value alone. `None`
/// is a quoted key that this reading cannot follow.
fn key_value(text: &str) -> Option<(Option<&str>, &str)> {
    if let Some(quote) = text.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        let (key, rest) = text[1..].split_once(quote)?;
        return match rest.strip_prefix(':') {
            Some(value) if value.is_empty() || value.starts_with(' ') => {
                Some((Some(key), value.trim_start()))
            }
            _ if rest.is_empty() => Some((None, text)),
            _ => None,
        };
    }
    // An open mapping or a marked key can carry a value past its line.
    let marked = |key: &str| key.starts_with(|c: char| "{[]}!&*|>%@`,".contains(c));
    if let Some((key, value)) = text.split_once(": ").filter(|(key, _)| !marked(key)) {
        return Some((Some(key), value.trim_start()));
    }
    Some(match text.strip_suffix(':').filter(|key| !marked(key)) {
        Some(key) => (Some(key), ""),
        None => (None, text),
    })
}

/// Whether a value ends on the line it starts on, or runs on only over lines
/// indented deeper than its key.
fn ends_on_its_line(value: &str, keyed: bool) -> bool {
    match value.chars().next() {
        // The text under a header is deeper than the key, not the header.
        Some('|' | '>') => keyed,
        Some('\'') => {
            let rest = value[1..].replace("''", "");
            rest.find('\'') == Some(rest.len().wrapping_sub(1))
        }
        Some('"') => value[1..].find('"') == Some(value.len().wrapping_sub(2)),
        Some(open @ ('{' | '[')) => {
            let close = if open == '{' { '}' } else { ']' };
            let quotes = |quote| value.matches(quote).count();
            value.ends_with(close)
                && value.matches(['{', '[']).count() == 1
                && value.matches(['}', ']']).count() == 1
                && (quotes('"') == 0 || quotes('\'') == 0)
                && (quotes('"') + quotes('\'')) % 2 == 0
        }
        Some('!' | '&' | '*' | '#' | '%' | '@' | '`' | '?' | '-') => {
            value.starts_with('-')
                && value != "-"
                && !value.starts_with("- ")
                && !value.starts_with("--")
        }
        _ => true,
    }
}
