//! Replacements in a bound literal that still yield a literal.
//!
//! Agents rename part of a value they named a step earlier: `f=docs/guide.md;
//! cat ${f//guide/notes}`, or turn a branch name into a file name: `b=feature/x;
//! echo ${b//\//-}`. The shell computes the result from the literal alone, so
//! it is as plain as the value it came from.
//!
//! Only `${NAME/PAT/REP}`, `${NAME//PAT/REP}`, `${NAME/#PAT/REP}` and
//! `${NAME/%PAT/REP}` are read (the `/REP` part may be left out). `PAT` holds
//! literal characters, the `*` and `?` wildcards and `\/` for a slash; `REP`
//! holds literal characters only, so neither `&` (which bash 5.2 replaces with
//! the match) nor an expansion, quote or escape is read. A pattern that could
//! match nothing, and any other character, leave the expansion as written.

use super::{matches, pattern_char, ReplacementBudget, MAX_PATTERN_CHARS, MAX_VALUE_CHARS};

/// A starred pattern tries every span of the value, so it is only read on a
/// value this short.
const MAX_STARRED_VALUE_CHARS: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    First,
    All,
    Prefix,
    Suffix,
}

struct Shape {
    mode: Mode,
    pattern: Vec<char>,
    replacement: String,
    end: usize,
}

/// The index after a replacement whose operator `/` is at `chars[at]`,
/// written only in the forms this module reads.
pub(super) fn shape_end(chars: &[char], at: usize) -> Option<usize> {
    shape(chars, at).map(|shape| shape.end)
}

/// The value `value` takes under the replacement whose operator is at
/// `word[at]`, with the index just past the closing brace.
pub(super) fn replaced(
    word: &[char],
    at: usize,
    value: &str,
    budget: &ReplacementBudget,
) -> Option<(String, usize)> {
    // Charge parsing even when the form is subsequently refused.
    budget.spend(word.len().checked_add(value.len())?)?;
    let shape = shape(word, at)?;
    let chars: Vec<char> = value.chars().collect();
    if shape.pattern.contains(&'*') && chars.len() > MAX_STARRED_VALUE_CHARS {
        return None;
    }
    let folded: Vec<char> = chars.iter().map(char::to_ascii_lowercase).collect();
    let folded_pattern: Vec<char> = shape.pattern.iter().map(char::to_ascii_lowercase).collect();
    let mut out = String::new();
    let mut index = 0;
    let mut replaced_once = false;
    while index <= chars.len() {
        let anchored = match shape.mode {
            Mode::Prefix => index == 0,
            Mode::Suffix | Mode::First | Mode::All => true,
        };
        let found = if anchored && !(shape.mode == Mode::First && replaced_once) {
            longest_at(
                &chars,
                &folded,
                index,
                &shape.pattern,
                &folded_pattern,
                shape.mode == Mode::Suffix,
                budget,
            )?
        } else {
            None
        };
        match found {
            Some(end) => {
                if out.len().checked_add(shape.replacement.len())? > MAX_VALUE_CHARS {
                    return None;
                }
                out.push_str(&shape.replacement);
                index = end;
                replaced_once = true;
                if shape.mode != Mode::All {
                    if out.len().checked_add(chars.len() - index)? > MAX_VALUE_CHARS {
                        return None;
                    }
                    out.extend(&chars[index..]);
                    break;
                }
            }
            None if index < chars.len() => {
                if out.len() == MAX_VALUE_CHARS {
                    return None;
                }
                out.push(chars[index]);
                index += 1;
            }
            None => break,
        }
    }
    (!out.is_empty() && super::start::literal(&out)).then_some((out, shape.end))
}

/// The end of the longest non-empty match of `pattern` starting at `from`;
/// with `to_end`, only a match that reaches the end of `chars` counts.
fn longest_at(
    chars: &[char],
    folded: &[char],
    from: usize,
    pattern: &[char],
    folded_pattern: &[char],
    to_end: bool,
    budget: &ReplacementBudget,
) -> Option<Option<usize>> {
    // Without a star only one span length can match; do not enumerate all
    // prefixes of a long value. With a star, both modes examine the same
    // candidate spans, longest first.
    let shortest = from.checked_add(1)?;
    let exact = from.checked_add(pattern.len())?;
    let (first, last) = if to_end {
        (chars.len(), chars.len())
    } else if pattern.contains(&'*') {
        (shortest, chars.len())
    } else {
        (exact, exact)
    };
    if first < shortest || last > chars.len() {
        return Some(None);
    }
    for end in (first..=last).rev() {
        budget.spend((end - from).checked_mul(pattern.len())?.checked_mul(2)?)?;
        let matched = matches(&chars[from..end], pattern);
        let insensitive = matches(&folded[from..end], folded_pattern);
        // The ambient shell case mode is not attested. The input and pattern
        // are ASCII literals/wildcards; refuse any span for which the ordinary
        // and ASCII case-insensitive matchers disagree. This also avoids
        // choosing a different first or longest match under either mode.
        if matched != insensitive {
            return None;
        }
        if matched {
            return Some(Some(end));
        }
    }
    Some(None)
}

fn shape(chars: &[char], at: usize) -> Option<Shape> {
    if chars.get(at) != Some(&'/') {
        return None;
    }
    let (mode, mut index) = match chars.get(at + 1) {
        Some('/') => (Mode::All, at + 2),
        Some('#') => (Mode::Prefix, at + 2),
        Some('%') => (Mode::Suffix, at + 2),
        _ => (Mode::First, at + 1),
    };
    let mut pattern = Vec::new();
    loop {
        match chars.get(index)? {
            '\\' if chars.get(index + 1) == Some(&'/') => {
                pattern.push('/');
                index += 2;
            }
            '/' | '}' => break,
            &c if pattern_char(c) => {
                pattern.push(c);
                index += 1;
            }
            _ => return None,
        }
    }
    if pattern.is_empty() || pattern.len() > MAX_PATTERN_CHARS || pattern.iter().all(|&c| c == '*')
    {
        return None;
    }
    let mut replacement = String::new();
    if chars[index] == '/' {
        index += 1;
        let close = chars[index..].iter().position(|&c| c == '}')? + index;
        if close - index > MAX_VALUE_CHARS {
            return None;
        }
        replacement = chars[index..close].iter().collect();
        if !super::start::literal(&replacement) {
            return None;
        }
        index = close;
    }
    Some(Shape {
        mode,
        pattern,
        replacement,
        end: index + 1,
    })
}
