//! The places of a command where a number changes nothing Guard decides.

use super::super::scan::{assignment_name, words_to};
use super::super::{
    command_begins, echoed, expansion, occurrences, operator_after, operator_before, plain_name,
};
use super::Range;
use crate::pretool::generic::chain_literals::inert::display::compared::NUMERIC_OPERATORS;
use crate::shell_structure::ShellCommandSubstitution;

/// Words that may stand ahead of a program without being one.
const LEADING_WORDS: [&str; 8] = ["if", "elif", "while", "until", "then", "else", "do", "!"];

/// The chain with each computation and `${NAME}` written as digits, so its
/// parentheses and braces are not read as a group.
pub(super) struct Places<'a> {
    pub(super) flat: Vec<char>,
    /// The chain as typed, and with its literals and heredocs masked. `flat`
    /// hides the names inside `${NAME}` and computations.
    chars: &'a [char],
    masked: &'a [char],
    begins: Vec<usize>,
    computations: Vec<Range>,
    /// The lookup prints at most one number, so an unquoted use is one word.
    single: bool,
    spans: &'a [ShellCommandSubstitution],
}

impl<'a> Places<'a> {
    pub(super) fn new(
        chars: &'a [char],
        masked: &'a [char],
        spans: &'a [ShellCommandSubstitution],
        computations: &[Range],
        single: bool,
    ) -> Self {
        let mut flat = masked.to_vec();
        for &(start, end) in computations {
            flat[start..end].fill('0');
        }
        for at in 0..flat.len() {
            if flat[at] != '$' || flat.get(at + 1) != Some(&'{') {
                continue;
            }
            let name = flat[at + 2..]
                .iter()
                .take_while(|c| **c == '_' || c.is_ascii_alphanumeric())
                .count();
            if name > 0 && flat.get(at + 2 + name) == Some(&'}') {
                flat[at..at + name + 3].fill('0');
            }
        }
        let begins = command_begins(&flat, spans);
        Self {
            flat,
            chars,
            masked,
            begins,
            computations: computations.to_vec(),
            single,
            spans,
        }
    }

    /// Whether the number at `slot` stands where its size decides nothing.
    /// `follow` lets it be the whole value of a second name.
    pub(super) fn takes_number(&self, slot: Range, follow: bool) -> bool {
        let begin = self.begins[slot.0];
        let word = self.word(slot);
        if echoed(&self.flat, self.spans, begin, slot.0) {
            return true;
        }
        if follow && self.kept_as_number(begin, word, slot) {
            return true;
        }
        let Some(before) = words_to(&self.flat, self.spans, begin, word.0) else {
            return false;
        };
        if self.flat[begin..word.0].iter().any(|c| "<>".contains(*c)) {
            return false;
        }
        let leading = before
            .iter()
            .take_while(|word| LEADING_WORDS.contains(&word.as_str()))
            .count();
        let Some((program, before)) = before[leading..].split_first() else {
            return false;
        };
        let text: String = self.flat[word.0..word.1]
            .iter()
            .filter(|c| **c != '"')
            .collect();
        // What the word holds around the number.
        let whole = self.bare(word) == slot;
        match program.as_str() {
            "[" | "test" => whole && self.compares(program, before, word),
            "head" | "tail" => {
                let last = before.last().map(String::as_str);
                let offset = usize::from(text.starts_with('+'));
                let value = self.bare(word).0 + offset == slot.0 && self.bare(word).1 == slot.1;
                let glued = text.starts_with("-n")
                    && self.bare(word).0 + 2 == slot.0
                    && self.bare(word).1 == slot.1;
                self.one_word(word, slot) && ((value && last == Some("-n")) || glued)
            }
            "sed" => {
                before.first().is_some_and(|word| word == "-n")
                    && before.len() == 1
                    && self.prints_lines(word)
            }
            _ => false,
        }
    }

    /// Whether the shell keeps `word` whole. Several numbers in an unquoted
    /// `head -n $n` are a count and then files; a computation over them fails.
    fn one_word(&self, word: Range, slot: Range) -> bool {
        self.single || self.bare(word) != word || self.computations.contains(&slot)
    }

    /// `[ LEFT -lt RIGHT ]` with the number on either side.
    fn compares(&self, program: &str, before: &[String], word: Range) -> bool {
        let end = (word.1..self.flat.len())
            .find(|&at| ";&|\n".contains(self.flat[at]))
            .unwrap_or(self.flat.len());
        let Some(after) = words_to(&self.flat, self.spans, word.1, end) else {
            return false;
        };
        let numeric = |word: &String| NUMERIC_OPERATORS.contains(&word.as_str());
        let closed = |rest: &[String]| match program {
            "[" => matches!(rest, [close] if close == "]"),
            _ => rest.is_empty(),
        };
        match before {
            [_, operator] => numeric(operator) && closed(&after),
            [] => after.first().is_some_and(numeric) && after.len() > 1 && closed(&after[2..]),
            _ => false,
        }
    }

    /// Whether the word is a `sed` script of numbers, `$NAME`, `,`, `+`,
    /// `;` and the commands `p` and `q`.
    fn prints_lines(&self, word: Range) -> bool {
        let (start, end) = self.bare(word);
        self.flat[start - 1] == '"'
            && self.flat[start..end].iter().enumerate().all(|(at, c)| {
                c.is_ascii_digit()
                    || ",;pq+".contains(*c)
                    || *c == '$'
                    || self.names_expansion(start + at)
            })
    }

    /// Whether the character at `at` belongs to the name of a `$NAME`.
    fn names_expansion(&self, at: usize) -> bool {
        let named = |c: char| c == '_' || c.is_ascii_alphanumeric();
        let length = self.flat[..=at]
            .iter()
            .rev()
            .take_while(|c| named(**c))
            .count();
        length > 0
            && at
                .checked_sub(length)
                .is_some_and(|dollar| self.flat[dollar] == '$')
    }

    /// `m=$((n+1))` as a whole command, every later use of `m` a place for a
    /// number too.
    fn kept_as_number(&self, begin: usize, word: Range, slot: Range) -> bool {
        let text: String = self.flat[word.0..slot.0].iter().collect();
        let quoted = text.ends_with('"');
        let Some(name) = text.strip_suffix('"').unwrap_or(&text).strip_suffix('=') else {
            return false;
        };
        if !self.flat[begin..word.0]
            .iter()
            .all(|c| c.is_ascii_whitespace())
            || slot.1 + usize::from(quoted) != word.1
            || !assignment_name(name)
            || name.contains(['+', '['])
            || !plain_name(name)
            || name.bytes().any(|byte| byte.is_ascii_uppercase())
            || operator_before(&self.flat, word.0).is_none()
            || operator_after(&self.flat, word.1).is_none()
        {
            return false;
        }
        let uses = occurrences(self.masked, name);
        // A use the masked text does not show is in a heredoc or a literal.
        if uses.len() != occurrences(self.chars, name).len() {
            return false;
        }
        uses.into_iter().filter(|&at| at != word.0).all(|at| {
            at > word.1
                && !self
                    .spans
                    .iter()
                    .any(|span| span.start <= at && at < span.end)
                && self
                    .computations
                    .iter()
                    .copied()
                    .find(|&(start, end)| start <= at && at < end)
                    .or_else(|| expansion(self.masked, at, name.len()))
                    .is_some_and(|slot| self.takes_number(slot, false))
        })
    }

    /// The shell word holding `slot`.
    fn word(&self, slot: Range) -> Range {
        let ends =
            |at: usize| self.flat[at].is_ascii_whitespace() || ";&|<>()".contains(self.flat[at]);
        let start = (0..slot.0)
            .rev()
            .find(|&at| ends(at))
            .map_or(0, |at| at + 1);
        let end = (slot.1..self.flat.len())
            .find(|&at| ends(at))
            .unwrap_or(self.flat.len());
        (start, end)
    }

    /// `word` without the double quotes around the whole of it.
    fn bare(&self, (start, end): Range) -> Range {
        if end - start >= 2 && self.flat[start] == '"' && self.flat[end - 1] == '"' {
            (start + 1, end - 1)
        } else {
            (start, end)
        }
    }
}
