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

use super::{matches, pattern_char, MAX_PATTERN_CHARS};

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
pub(super) fn replaced(word: &[char], at: usize, value: &str) -> Option<(String, usize)> {
    let shape = shape(word, at)?;
    let chars: Vec<char> = value.chars().collect();
    if shape.pattern.contains(&'*') && chars.len() > MAX_STARRED_VALUE_CHARS {
        return None;
    }
    let mut out = String::new();
    let mut index = 0;
    let mut replaced_once = false;
    while index <= chars.len() {
        let anchored = match shape.mode {
            Mode::Prefix => index == 0,
            Mode::Suffix | Mode::First | Mode::All => true,
        };
        let found = (anchored && !(shape.mode == Mode::First && replaced_once))
            .then(|| longest_at(&chars, index, &shape.pattern, shape.mode == Mode::Suffix))
            .flatten();
        match found {
            Some(end) => {
                out.push_str(&shape.replacement);
                index = end;
                replaced_once = true;
                if shape.mode != Mode::All {
                    out.extend(&chars[index..]);
                    break;
                }
            }
            None if index < chars.len() => {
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
fn longest_at(chars: &[char], from: usize, pattern: &[char], to_end: bool) -> Option<usize> {
    let shortest = from + 1;
    let ends: Vec<usize> = if to_end {
        vec![chars.len()]
    } else {
        (shortest..=chars.len()).rev().collect()
    };
    ends.into_iter()
        .filter(|&end| end >= shortest)
        .find(|&end| matches(&chars[from..end], pattern))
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
