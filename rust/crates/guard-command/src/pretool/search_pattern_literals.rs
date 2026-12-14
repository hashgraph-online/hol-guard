//! The literal text a regular-expression search pattern cannot match without.
//!
//! A search such as `qoder.*(resume|wait)|(resume|wait).*qoder` uses
//! operators the plain reading refuses, yet every line it prints holds the
//! word `qoder`. This reading keeps, for each top-level alternative, the runs
//! of characters that stay literal in every dialect a search could run the
//! pattern in: `grep` basic and extended, ripgrep and Perl-compatible. A line
//! the pattern matches holds each run of one alternative, in order, so a file
//! that holds no alternative's runs adds nothing to the search's output.
//!
//! A run ends at any character an operator could make optional or repeat.
//! The character before a quantifier is dropped from its run, since `ab*`
//! needs only `a`. Groups, classes and intervals contribute no run: in basic
//! `grep` a parenthesis is literal, and reading less keeps the check wide.
//! Anything that could change what a later character means, or end the
//! match before it, is refused instead: an inline flag such as `(?x)`, a
//! verb such as `(*ACCEPT)`, a numbered or lettered escape other than the
//! plain class and boundary escapes, an escaped parenthesis or brace (a
//! group or interval in basic `grep`), `\|` inside a group (an alternative
//! in basic `grep` even there), a brace that is not an interval, and any
//! byte that is not printable ASCII.

/// The regex a file must match before `pattern` could match it, or `None`
/// when the pattern cannot be read that way. Each alternative becomes its
/// runs joined by `.*`; the caller matches case-insensitively with `.`
/// crossing lines, which is wider than any dialect.
pub(super) fn required_reading(pattern: &str) -> Option<String> {
    let bytes = pattern.as_bytes();
    if !bytes.iter().all(|byte| (b' '..=b'~').contains(byte)) {
        return None;
    }
    let mut alternatives: Vec<Vec<String>> = vec![Vec::new()];
    let mut run = String::new();
    let mut depth = 0usize;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        index += 1;
        match byte {
            b'|' if depth == 0 => {
                finish(&mut run, alternatives.last_mut()?);
                alternatives.push(Vec::new());
            }
            // `(?` opens an inline flag or an assertion, and `(*` a
            // Perl-compatible verb such as `(*ACCEPT)`, which ends the match
            // before the runs after it.
            b'(' => {
                if matches!(bytes.get(index), Some(b'?' | b'*')) {
                    return None;
                }
                finish(&mut run, alternatives.last_mut()?);
                depth += 1;
            }
            b')' => {
                depth = depth.checked_sub(1)?;
            }
            b'[' => {
                finish(&mut run, alternatives.last_mut()?);
                index = skip_class(bytes, index)?;
            }
            b'{' => {
                run.pop();
                finish(&mut run, alternatives.last_mut()?);
                index = skip_interval(bytes, index)?;
            }
            b'*' | b'+' | b'?' => {
                run.pop();
                finish(&mut run, alternatives.last_mut()?);
            }
            b'.' | b'^' | b'$' => finish(&mut run, alternatives.last_mut()?),
            b'\\' => {
                let escaped = *bytes.get(index)?;
                index += 1;
                match escaped {
                    b'|' if depth == 0 => {
                        finish(&mut run, alternatives.last_mut()?);
                        alternatives.push(Vec::new());
                    }
                    b'|' | b'(' | b')' | b'{' | b'}' => return None,
                    b's' | b'S' | b'w' | b'W' | b'd' | b'D' | b'b' | b'B' => {
                        finish(&mut run, alternatives.last_mut()?);
                    }
                    escaped if escaped.is_ascii_alphanumeric() => return None,
                    // Basic `grep` reads `\+` and `\?` as quantifiers on the
                    // character before them.
                    b'+' | b'?' => {
                        run.pop();
                        finish(&mut run, alternatives.last_mut()?);
                    }
                    // Other escaped punctuation is a literal or an anchor.
                    _ => finish(&mut run, alternatives.last_mut()?),
                }
            }
            byte if depth == 0 => run.push(char::from(byte)),
            _ => {}
        }
    }
    if depth != 0 {
        return None;
    }
    finish(&mut run, alternatives.last_mut()?);
    if alternatives.iter().any(Vec::is_empty) {
        return None;
    }
    Some(
        alternatives
            .iter()
            .map(|runs| {
                runs.iter()
                    .map(|run| regex::escape(run))
                    .collect::<Vec<_>>()
                    .join(".*")
            })
            .collect::<Vec<_>>()
            .join("|"),
    )
}

fn finish(run: &mut String, runs: &mut Vec<String>) {
    if !run.is_empty() {
        runs.push(std::mem::take(run));
    }
}

/// The index after a bracket class that opened before `index`. A `]` first
/// in the class, after an optional `^`, is a member. A nested `[` or a
/// backslash is read differently across dialects, so either refuses.
fn skip_class(bytes: &[u8], mut index: usize) -> Option<usize> {
    if bytes.get(index) == Some(&b'^') {
        index += 1;
    }
    if bytes.get(index) == Some(&b']') {
        index += 1;
    }
    loop {
        match *bytes.get(index)? {
            b']' => return Some(index + 1),
            b'[' | b'\\' => return None,
            _ => index += 1,
        }
    }
}

/// The index after an interval `{n}`, `{n,}`, `{,m}` or `{n,m}` that opened
/// before `index`. Extended `grep` reads a brace that is no interval as a
/// literal, so a `|` after it would be an alternative; such a brace refuses.
fn skip_interval(bytes: &[u8], index: usize) -> Option<usize> {
    let length = bytes[index..]
        .iter()
        .take_while(|byte| byte.is_ascii_digit() || **byte == b',')
        .count();
    let body = &bytes[index..index + length];
    let commas = body.iter().filter(|byte| **byte == b',').count();
    (length > 0 && commas <= 1 && body != b"," && bytes.get(index + length) == Some(&b'}'))
        .then_some(index + length + 1)
}

#[cfg(test)]
#[path = "search_pattern_literals_tests.rs"]
mod tests;
