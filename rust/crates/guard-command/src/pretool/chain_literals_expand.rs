//! Expansions of a bound literal that still yield a literal.
//!
//! Agents split a value they named a step earlier: `t=api:v2; id=${t%%:*};
//! echo "$id"`, or count from a line they named: `L=5; sed -n
//! "${L},$((L+3))p" README.md`. The shell computes both from the literal
//! alone, so the result is as plain as the value it came from. Writing it in
//! place lets the step be judged on its real operand.
//!
//! Only these forms are read:
//!
//! - `${NAME%PAT}`, `${NAME%%PAT}`, `${NAME#PAT}` and `${NAME##PAT}`, where
//!   `PAT` holds only literal characters and the `*` and `?` wildcards. A
//!   bracket, a quote, an escape, a nested expansion or a character that an
//!   extended glob reads (`(`, `|`, `!`, `^`, `~`, `#`) leaves the expansion
//!   as written.
//! - `$((EXPR))`, where `EXPR` adds, subtracts or multiplies non-negative
//!   integers and bound names whose value is a non-negative integer. A
//!   negative or overflowing result, or any other operator, is left as
//!   written: a leading `-` could read as an option.
//!
//! - `${NAME/PAT/REP}` and its `//`, `/#` and `/%` forms (see `replace`).
//!
//! The result must itself be a non-empty literal, or the expansion is left
//! as written.

use super::{
    exit_status::Receives, identifier, listed, start, substitute_word, Binding, KEYWORDS,
    MAX_VALUE_CHARS,
};
use std::cell::Cell;
use std::collections::HashMap;

/// One budget across every replacement attempt during a projection,
/// including repeats in loop/body and printf classification. Exhaustion
/// discards the complete projection, not just the last expansion.
const MAX_REPLACEMENT_WORK: usize = 250_000;

pub(super) struct ReplacementBudget {
    remaining: Cell<usize>,
    exhausted: Cell<bool>,
}

impl ReplacementBudget {
    pub(super) fn new() -> Self {
        Self {
            remaining: Cell::new(MAX_REPLACEMENT_WORK),
            exhausted: Cell::new(false),
        }
    }

    pub(super) fn spend(&self, cost: usize) -> Option<()> {
        if self.exhausted.get() {
            return None;
        }
        match self.remaining.get().checked_sub(cost) {
            Some(left) => {
                self.remaining.set(left);
                Some(())
            }
            None => {
                self.exhausted.set(true);
                None
            }
        }
    }

    pub(super) fn exhausted(&self) -> bool {
        self.exhausted.get()
    }
}

const MAX_DIGITS: usize = 9;
/// Trims try every cut of a value of at most 256 characters, and each match
/// takes up to value-length times pattern-length steps, so a longer pattern
/// is left as written.
const MAX_PATTERN_CHARS: usize = 128;

/// The text an expansion at `word[index]` (a `$`) yields from `bindings`,
/// with the index just past it; `None` when it is not one of the forms read
/// here.
pub(super) fn expansion(
    word: &[char],
    index: usize,
    bindings: &HashMap<String, Binding>,
    budget: &ReplacementBudget,
) -> Option<(String, usize)> {
    match word.get(index + 1..index + 3) {
        Some(['(', '(']) => arithmetic(word, index, bindings),
        Some(['{', _]) => trimmed(word, index, bindings, budget),
        _ => None,
    }
}

fn bound<'a>(bindings: &'a HashMap<String, Binding>, name: &str) -> Option<&'a str> {
    bindings
        .get(name)
        .filter(|binding| !binding.exit_status)
        .map(|binding| binding.value.as_str())
}

fn trimmed(
    word: &[char],
    index: usize,
    bindings: &HashMap<String, Binding>,
    budget: &ReplacementBudget,
) -> Option<(String, usize)> {
    let from = index + 2;
    let length = word[from..]
        .iter()
        .take_while(|&&c| c == '_' || c.is_ascii_alphanumeric())
        .count();
    if length == 0 || word[from].is_ascii_digit() {
        return None;
    }
    let name: String = word[from..from + length].iter().collect();
    let value = bound(bindings, &name)?;
    let operator_at = from + length;
    if word.get(operator_at) == Some(&'/') {
        return replace::replaced(word, operator_at, value, budget);
    }
    let (suffix, longest, pattern_at) = match word.get(operator_at..operator_at + 2)? {
        ['%', '%'] => (true, true, operator_at + 2),
        ['#', '#'] => (false, true, operator_at + 2),
        ['%', _] => (true, false, operator_at + 1),
        ['#', _] => (false, false, operator_at + 1),
        _ => return None,
    };
    let close = word[pattern_at..].iter().position(|&c| c == '}')? + pattern_at;
    let pattern = &word[pattern_at..close];
    if pattern.len() > MAX_PATTERN_CHARS || !pattern.iter().all(|&c| pattern_char(c)) {
        return None;
    }
    let result = trim(value, pattern, suffix, longest);
    (!result.is_empty() && start::literal(&result)).then_some((result, close + 1))
}

/// `value` with the shortest or longest match of `pattern` removed from its
/// start or end, as `#`, `##`, `%` and `%%` do.
fn trim(value: &str, pattern: &[char], suffix: bool, longest: bool) -> String {
    let chars: Vec<char> = value.chars().collect();
    let cuts: Vec<usize> = if suffix {
        (0..=chars.len()).collect()
    } else {
        (0..=chars.len()).rev().collect()
    };
    // Longest first for `##` and `%%`, shortest first for `#` and `%`.
    let ordered: Vec<usize> = if longest {
        cuts
    } else {
        cuts.into_iter().rev().collect()
    };
    for cut in ordered {
        let (kept, removed) = if suffix {
            (&chars[..cut], &chars[cut..])
        } else {
            (&chars[cut..], &chars[..cut])
        };
        if matches(removed, pattern) {
            return kept.iter().collect();
        }
    }
    value.to_owned()
}

/// Whether `text` matches the `*` / `?` glob `pattern`, in time linear in
/// `text` times `pattern`: on a miss it only retries from the latest `*`.
pub(crate) fn matches(text: &[char], pattern: &[char]) -> bool {
    let (mut t, mut p) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        match pattern.get(p) {
            Some('*') => {
                star = Some((p, t));
                p += 1;
            }
            Some(&c) if c == '?' || c == text[t] => {
                t += 1;
                p += 1;
            }
            _ => match star {
                Some((star_p, star_t)) => {
                    p = star_p + 1;
                    t = star_t + 1;
                    star = Some((star_p, star_t + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

fn arithmetic(
    word: &[char],
    index: usize,
    bindings: &HashMap<String, Binding>,
) -> Option<(String, usize)> {
    let from = index + 3;
    let close = word[from..]
        .windows(2)
        .position(|pair| pair == ['(', ')'].as_slice());
    if close.is_some() {
        return None;
    }
    let end = word[from..]
        .windows(2)
        .position(|pair| pair == [')', ')'].as_slice())?
        + from;
    let expression: String = word[from..end].iter().collect();
    let total = evaluate(&expression, bindings)?;
    Some((total.to_string(), end + 2))
}

/// `a + b * c` over non-negative operands, with `*` binding tighter.
fn evaluate(expression: &str, bindings: &HashMap<String, Binding>) -> Option<u64> {
    let mut sum: i64 = 0;
    let mut term: Option<i64> = None;
    let mut sign: i64 = 1;
    let mut pending_multiply = false;
    let mut chars = expression.chars().peekable();
    let mut expect_operand = true;
    while let Some(&c) = chars.peek() {
        if c == ' ' {
            chars.next();
            continue;
        }
        if expect_operand {
            let mut token = String::new();
            while let Some(&c) = chars.peek() {
                if c == '_' || c.is_ascii_alphanumeric() {
                    token.push(c);
                    chars.next();
                } else {
                    break;
                }
            }
            let operand = operand(&token, bindings)?;
            term = Some(match (term, pending_multiply) {
                (Some(left), true) => left.checked_mul(operand)?,
                _ => operand,
            });
            expect_operand = false;
            continue;
        }
        chars.next();
        match c {
            '*' => pending_multiply = true,
            '+' | '-' => {
                sum = sum.checked_add(sign.checked_mul(term.take()?)?)?;
                sign = if c == '+' { 1 } else { -1 };
                pending_multiply = false;
            }
            _ => return None,
        }
        expect_operand = true;
    }
    if expect_operand {
        return None;
    }
    let total = sum.checked_add(sign.checked_mul(term?)?)?;
    u64::try_from(total).ok()
}

fn operand(token: &str, bindings: &HashMap<String, Binding>) -> Option<i64> {
    let digits = if token.chars().all(|c| c.is_ascii_digit()) {
        token
    } else if token.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic()) {
        bound(bindings, token)?
    } else {
        return None;
    };
    // A leading zero reads as octal in the shell.
    if digits.is_empty()
        || digits.len() > MAX_DIGITS
        || (digits.len() > 1 && digits.starts_with('0'))
        || !digits.chars().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    digits.parse().ok()
}

/// The literal an assignment such as `id=${t%%:*}` or `end=$((L+3))` keeps,
/// once its bound uses are written out; `None` while anything else remains.
pub(super) fn resolved_value(
    word: &[char],
    bindings: &HashMap<String, Binding>,
    budget: &ReplacementBudget,
) -> Option<String> {
    let equals = word.iter().position(|&c| c == '=')?;
    let name: String = word[..equals].iter().collect();
    if !identifier(&name) {
        return None;
    }
    let text = substitute_word(&word[equals + 1..], bindings, Receives::Anything, budget)?;
    let value = text
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(&text);
    (!value.is_empty()
        && value.chars().count() <= MAX_VALUE_CHARS
        && start::literal(value)
        && !listed(KEYWORDS, value))
    .then(|| value.to_owned())
}

/// The index after a `${NAME%PAT}`-style trim or a `$((EXPR))` at
/// `chars[index]` written only in the forms [`expansion`] reads, whether or
/// not its names are bound; `None` for any other shape.
pub(super) fn shape_end(chars: &[char], index: usize) -> Option<usize> {
    if chars.get(index + 1..index + 3) == Some(&['(', '(']) {
        let from = index + 3;
        let end = chars[from..]
            .windows(2)
            .position(|pair| pair == [')', ')'].as_slice())?
            + from;
        let body = &chars[from..end];
        return body
            .iter()
            .all(|&c| {
                c == '_' || c == ' ' || c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '*')
            })
            .then_some(end + 2);
    }
    if chars.get(index + 1) != Some(&'{') {
        return None;
    }
    let from = index + 2;
    let length = chars[from..]
        .iter()
        .take_while(|&&c| c == '_' || c.is_ascii_alphanumeric())
        .count();
    let mut at = from + length;
    if length > 0 && chars.get(at) == Some(&'/') {
        return replace::shape_end(chars, at);
    }
    if length == 0 || !matches!(chars.get(at), Some('%' | '#')) {
        return None;
    }
    at += 1 + usize::from(chars.get(at + 1) == chars.get(at));
    let close = chars[at..].iter().position(|&c| c == '}')? + at;
    (close - at <= MAX_PATTERN_CHARS && chars[at..close].iter().all(|&c| pattern_char(c)))
        .then_some(close + 1)
}

fn pattern_char(c: char) -> bool {
    c == '*' || c == '?' || start::literal(&c.to_string())
}

#[path = "chain_literals_replace.rs"]
mod replace;

#[cfg(test)]
#[path = "chain_literals_expand_tests.rs"]
mod tests;
