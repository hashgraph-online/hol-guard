//! Parameter expansions that trim or replace the loop variable in a body.
//!
//! `for f in report.csv notes.csv; do head -3 "$f" > "${f%.csv}.txt"; done`
//! reads each name with its extension taken off. The shell works the
//! expansion out on every pass, so the first pass runs
//! `head -3 "report.csv" > "report.txt"`. When the pattern or word inside the
//! braces is plain text, the value is the same on any shell, so each pass is
//! written out with that value in place and proven like any other unrolled
//! pass.
//!
//! The forms read are the prefix and suffix trims (`#`, `##`, `%`, `%%`),
//! the defaults and alternates (`-`, `:-`, `+`, `:+`) and the replacements
//! (`/`, `//`). A trim pattern may hold `*` and `?`; anything else inside the
//! braces is plain text. A value written out must itself be plain text, so a
//! trim that leaves `~1` or `=name`, which a shell would expand once written
//! out bare, keeps the loop's review.

use super::words::safe_value;

// Charge a conservative estimate of wildcard matcher cells across the
// entire loop, not per word or expansion. Exhaustion keeps review.
const MAX_TRIM_WORK: usize = 1_000_000;

/// The loop body text, `rest`, once for each word, with every trim, default
/// or replacement of the loop variable written out as its value on that
/// pass. Arithmetic expansions are written out the same way.
///
/// `Some(None)` when the body holds neither. `None` when it holds one this
/// does not evaluate; that loop keeps its review.
pub(super) fn evaluated_bodies(
    rest: &str,
    name: &str,
    words: &[String],
) -> Option<Option<Vec<String>>> {
    let opening = format!("${{{name}");
    // Ordinary braced references use the existing reference reader, including
    // references inside substitutions. Only possible operator expansions need
    // the stricter projection below.
    let has_operator = rest.match_indices(opening.as_str()).any(|(index, _)| {
        rest[index + opening.len()..]
            .chars()
            .next()
            .is_some_and(|c| c != '}' && !c.is_ascii_alphanumeric() && c != '_')
    });
    if !has_operator {
        return super::arithmetic::evaluated_bodies(rest, name, words);
    }
    // Check the existing body limit before writing out each parameter pass.
    // A here-document keeps its text when its delimiter is quoted, so the
    // expansion this would write out may never happen there.
    if rest.len() > super::MAX_BODY_BYTES || rest.contains("<<") || words.len() > super::MAX_WORDS {
        return None;
    }
    let mut trim_work = MAX_TRIM_WORK;
    let bodies = words
        .iter()
        .map(|word| evaluated(rest, name, word, &mut trim_work))
        .collect::<Option<Vec<String>>>()?;
    if bodies.iter().all(|body| body == rest) {
        return super::arithmetic::evaluated_bodies(rest, name, words);
    }
    if bodies.iter().any(|body| body.contains("$((")) {
        return None;
    }
    Some(Some(bodies))
}

/// `text` with each operator expansion of `name` outside single quotes
/// replaced by its value for `word`. A plain `${name}` is left for the
/// ordinary reference reader.
fn evaluated(text: &str, name: &str, word: &str, trim_work: &mut usize) -> Option<String> {
    let opening = format!("${{{name}");
    let mut out = String::with_capacity(text.len());
    let mut single = false;
    let mut double = false;
    let mut index = 0;
    while let Some(character) = text[index..].chars().next() {
        let rest = &text[index..];
        if single {
            single = character != '\'';
        } else if character == '\'' && !double {
            single = true;
        } else if character == '"' {
            double = !double;
        } else if character == '\\' {
            let escaped = rest[1..].chars().next().map_or(0, char::len_utf8);
            out.push_str(&rest[..1 + escaped]);
            index += 1 + escaped;
            continue;
        } else if rest.starts_with("$$") {
            // A PID expansion cannot open a braced parameter at its second dollar.
            return None;
        } else if rest.starts_with("$(") || character == '`' {
            // Substitutions have their own quoting context. This linear
            // parameter projection does not model that nested grammar.
            return None;
        } else if let Some(length) = plain_reference(rest) {
            // `${other}` is left for the ordinary reference reader, which
            // decides whether it follows that name.
            out.push_str(&rest[..length]);
            index += length;
            continue;
        } else if !double && matches!(character, '{' | '}' | '~') {
            // Braces and tildes outside quotes can change the projected argument shape.
            return None;
        } else if let Some(inner) = rest.strip_prefix(opening.as_str()) {
            let end = inner.find('}')?;
            let operation = &inner[..end];
            if operation.is_empty() {
                let length = opening.len() + end + 1;
                out.push_str(&rest[..length]);
                index += length;
                continue;
            }
            // `${name_suffix}` names another variable, which the
            // ordinary reader decides.
            if operation.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                out.push_str(&rest[..opening.len()]);
                index += opening.len();
                continue;
            }
            let value = value(operation, word, trim_work)?;
            if !(value.is_empty() || (safe_value(&value) && plain_result(&value))) {
                return None;
            }
            let tail = &inner[end + 1..];
            // Bare projection can create a redirection descriptor or
            // assignment prefix that the original expansion did not parse as syntax.
            let name_tail =
                tail.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
            let digit_tail = tail.trim_start_matches(|c: char| c.is_ascii_digit());
            if !double
                && (name_tail.starts_with('=')
                    || digit_tail.starts_with(['<', '>'])
                    || (value.is_empty() && tail.starts_with(['~', '!'])))
            {
                // An empty value must not expose a new tilde or shell negation.
                return None;
            }
            out.push_str(&value);
            index += opening.len() + end + 1;
            continue;
        }
        out.push(character);
        index += character.len_utf8();
    }
    Some(out)
}

/// The length of a `${NAME}` that opens `text`, with nothing but the name
/// between its braces.
fn plain_reference(text: &str) -> Option<usize> {
    let inner = text.strip_prefix("${")?;
    let end = inner.find(|c: char| !c.is_ascii_alphanumeric() && c != '_')?;
    (end > 0 && inner[end..].starts_with('}')).then_some(end + 3)
}

/// A written-out value no shell reads as more than its text: no tilde, no
/// leading `=` for zsh, and no `=` that would turn a command word into an
/// assignment.
fn plain_result(value: &str) -> bool {
    !value.contains(['~', '^', '='])
}

/// The value of `${NAME<operation>}` when the variable holds `word`.
fn value(operation: &str, word: &str, trim_work: &mut usize) -> Option<String> {
    if let Some(pattern) = operation.strip_prefix("##") {
        return Some(trim_prefix(word, pattern, true, trim_work)?.to_owned());
    }
    if let Some(pattern) = operation.strip_prefix('#') {
        return Some(trim_prefix(word, pattern, false, trim_work)?.to_owned());
    }
    if let Some(pattern) = operation.strip_prefix("%%") {
        return Some(trim_suffix(word, pattern, true, trim_work)?.to_owned());
    }
    if let Some(pattern) = operation.strip_prefix('%') {
        return Some(trim_suffix(word, pattern, false, trim_work)?.to_owned());
    }
    if let Some(default) = operation
        .strip_prefix(":-")
        .or_else(|| operation.strip_prefix('-'))
    {
        literal(default)?;
        // Every loop word is set and not empty, so the default never shows.
        return Some(word.to_owned());
    }
    if let Some(alternate) = operation
        .strip_prefix(":+")
        .or_else(|| operation.strip_prefix('+'))
    {
        return Some(literal(alternate)?.to_owned());
    }
    if let Some(replacement) = operation.strip_prefix("//") {
        let (from, to) = replacement.split_once('/')?;
        // zsh reads a leading `#` or `%` as an anchor in this form too.
        if from.is_empty() || from.starts_with(['#', '%']) {
            return None;
        }
        return Some(word.replace(literal(from)?, literal(to)?));
    }
    if let Some(replacement) = operation.strip_prefix('/') {
        let (from, to) = replacement.split_once('/')?;
        if from.is_empty() || from.starts_with(['#', '%']) {
            return None;
        }
        return Some(word.replacen(literal(from)?, literal(to)?, 1));
    }
    None
}

/// Text inside the braces that holds nothing the shell would expand or
/// match, or `None`.
fn literal(text: &str) -> Option<&str> {
    (text.is_empty() || (safe_value(text) && plain_result(text))).then_some(text)
}

/// A trim pattern of plain text, `*` and `?`, or `None`.
fn pattern(text: &str) -> Option<&str> {
    let stripped: String = text.chars().filter(|c| !matches!(c, '*' | '?')).collect();
    (stripped.is_empty() || (safe_value(&stripped) && plain_result(&stripped))).then_some(text)
}

/// `word` with the shortest, or with `longest` the longest, prefix that
/// `pattern` matches taken off; `word` itself when none matches.
fn trim_prefix<'a>(
    word: &'a str,
    pattern_text: &str,
    longest: bool,
    trim_work: &mut usize,
) -> Option<&'a str> {
    let pattern = pattern(pattern_text)?;
    if !pattern.contains(['*', '?']) {
        return Some(word.strip_prefix(pattern).unwrap_or(word));
    }
    charge_trim_work(word, pattern, trim_work)?;
    let mut cuts: Vec<usize> = word.char_indices().map(|(at, _)| at).collect();
    cuts.push(word.len());
    if longest {
        cuts.reverse();
    }
    Some(
        cuts.into_iter()
            .find(|&cut| matches(pattern, &word[..cut]))
            .map_or(word, |cut| &word[cut..]),
    )
}

/// `word` with the shortest, or with `longest` the longest, suffix that
/// `pattern` matches taken off; `word` itself when none matches.
fn trim_suffix<'a>(
    word: &'a str,
    pattern_text: &str,
    longest: bool,
    trim_work: &mut usize,
) -> Option<&'a str> {
    let pattern = pattern(pattern_text)?;
    if !pattern.contains(['*', '?']) {
        return Some(word.strip_suffix(pattern).unwrap_or(word));
    }
    charge_trim_work(word, pattern, trim_work)?;
    let mut cuts: Vec<usize> = word.char_indices().map(|(at, _)| at).collect();
    cuts.push(word.len());
    if !longest {
        cuts.reverse();
    }
    Some(
        cuts.into_iter()
            .find(|&cut| matches(pattern, &word[cut..]))
            .map_or(word, |cut| &word[..cut]),
    )
}

/// Bound the aggregate candidate cuts and matcher cells before allocating
/// them. Byte lengths conservatively bound the character dimensions.
fn charge_trim_work(word: &str, pattern: &str, trim_work: &mut usize) -> Option<()> {
    let width = word.len().checked_add(1)?;
    let cost = pattern
        .len()
        .checked_add(1)?
        .checked_mul(width)?
        .checked_mul(width)?;
    *trim_work = trim_work.checked_sub(cost)?;
    Some(())
}

/// Whether `pattern`, of plain text, `*` and `?`, matches all of `text`.
fn matches(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    super::super::generic::chain_literals::expand::matches(&text, &pattern)
}

#[cfg(test)]
#[path = "for_loop_unroll_parameter_tests.rs"]
mod tests;
