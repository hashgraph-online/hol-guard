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
//! needs only `a`. Groups, classes and intervals contribute no run, and
//! reading less keeps the check wide.
//!
//! The dialects disagree on brackets. `\(` is a literal in extended `grep`,
//! ripgrep and Perl and opens a group in basic `grep`, where `(` is the
//! literal. A pattern is therefore read once each way, and a file is cleared
//! only when it meets neither reading. A bracket that is never closed is an
//! error, which prints nothing, or a literal, so it is read as one.
//!
//! Anything that could change what a later character means, or end the
//! match before it, is refused instead: an inline flag such as `(?x)`, a
//! verb such as `(*ACCEPT)`, a numbered or lettered escape other than the
//! plain class and boundary escapes, a group closed before it opens, a brace
//! that only some dialects read as an interval, and any byte that is not
//! printable ASCII.

/// The regex a file must match before `pattern` could match it, or `None`
/// when the pattern cannot be read that way. Each alternative becomes its
/// runs joined by `.*`; the caller matches case-insensitively with `.`
/// crossing lines, which is wider than any dialect.
pub(super) fn required_reading(pattern: &str) -> Option<String> {
    let bytes = pattern.as_bytes();
    if !bytes.iter().all(|byte| (b' '..=b'~').contains(byte)) {
        return None;
    }
    let extended = read_or_literal(bytes, Groups::Plain, Bar::Splits)?;
    // Without an escaped bracket or bar, basic `grep` reads every bracket and
    // bar as text, so its match holds all the first reading asks for.
    let escaped = bytes
        .windows(2)
        .any(|pair| pair[0] == b'\\' && matches!(pair[1], b'(' | b')' | b'{' | b'}' | b'|'));
    if !escaped {
        return Some(extended);
    }
    let basic = read_or_literal(bytes, Groups::Escaped, Bar::Literal)?;
    Some(if basic == extended {
        extended
    } else {
        format!("{extended}|{basic}")
    })
}

/// `pattern` read with one spelling of a group, or with none when a group
/// opens and is never closed.
fn read_or_literal(bytes: &[u8], groups: Groups, bar: Bar) -> Option<String> {
    let reading = match read(bytes, groups, bar)? {
        Reading::NeverClosed => read(bytes, Groups::Neither, bar)?,
        reading => reading,
    };
    match reading {
        Reading::Runs(runs) => Some(runs),
        Reading::NeverClosed => None,
    }
}

/// What a `|` with no backslash is outside a group.
#[derive(Clone, Copy, PartialEq)]
enum Bar {
    Splits,
    /// Text, as in basic `grep`.
    Literal,
}

/// Which spelling of a parenthesis opens a group.
#[derive(Clone, Copy, PartialEq)]
enum Groups {
    /// `(`, as in extended `grep`, ripgrep and Perl.
    Plain,
    /// `\(`, as in basic `grep`.
    Escaped,
    /// Neither: every parenthesis is a literal.
    Neither,
}

enum Reading {
    Runs(String),
    /// Groups open and none of them closes.
    NeverClosed,
}

/// `pattern` read with one spelling of a group, or `None` when it cannot be
/// read that way.
fn read(bytes: &[u8], groups: Groups, bar: Bar) -> Option<Reading> {
    let mut alternatives: Vec<Vec<String>> = vec![Vec::new()];
    let mut run = String::new();
    let mut depth = 0usize;
    let mut closed = false;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        index += 1;
        match byte {
            b'|' if depth == 0 => {
                finish(&mut run, alternatives.last_mut()?);
                if bar == Bar::Splits {
                    alternatives.push(Vec::new());
                }
            }
            // `(?` opens an inline flag or an assertion, and `(*` a
            // Perl-compatible verb such as `(*ACCEPT)`, which ends the match
            // before the runs after it.
            b'(' => {
                if matches!(bytes.get(index), Some(b'?' | b'*')) {
                    return None;
                }
                finish(&mut run, alternatives.last_mut()?);
                depth += usize::from(groups == Groups::Plain);
            }
            b')' => {
                finish(&mut run, alternatives.last_mut()?);
                if groups == Groups::Plain {
                    depth = depth.checked_sub(1)?;
                    closed = true;
                }
            }
            b'[' => {
                finish(&mut run, alternatives.last_mut()?);
                index = skip_class(bytes, index)?;
            }
            b'{' => {
                run.pop();
                finish(&mut run, alternatives.last_mut()?);
                index = skip_interval(bytes, index, b"}")?;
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
                    // Inside a group an alternative adds no run either.
                    b'|' => {}
                    b'(' => {
                        finish(&mut run, alternatives.last_mut()?);
                        depth += usize::from(groups == Groups::Escaped);
                    }
                    b')' => {
                        finish(&mut run, alternatives.last_mut()?);
                        if groups == Groups::Escaped {
                            depth = depth.checked_sub(1)?;
                            closed = true;
                        }
                    }
                    b'{' if groups == Groups::Escaped => {
                        run.pop();
                        finish(&mut run, alternatives.last_mut()?);
                        index = skip_interval(bytes, index, br"\}")?;
                    }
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
        return (!closed).then_some(Reading::NeverClosed);
    }
    finish(&mut run, alternatives.last_mut()?);
    if alternatives.iter().any(Vec::is_empty) {
        return None;
    }
    Some(Reading::Runs(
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
    ))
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
/// before `index` and ends in `close`. A brace around anything else is a
/// literal or an error in every dialect, so reading goes on inside it. One
/// that holds only digits, commas and spaces but is none of these forms, such
/// as `{,}` or `{ 1 }`, is an interval to some dialects and refuses.
fn skip_interval(bytes: &[u8], index: usize, close: &[u8]) -> Option<usize> {
    let length = bytes[index..]
        .iter()
        .take_while(|byte| byte.is_ascii_digit() || matches!(**byte, b',' | b' '))
        .count();
    if !bytes[index + length..].starts_with(close) {
        return Some(index);
    }
    let body = &bytes[index..index + length];
    let commas = body.iter().filter(|byte| **byte == b',').count();
    (length > 0 && commas <= 1 && body != b"," && !body.contains(&b' '))
        .then_some(index + length + close.len())
}

#[cfg(test)]
#[path = "search_pattern_literals_tests.rs"]
mod tests;
