//! Facts about the line around a match, kept up to date as a scan walks
//! forward through its matches.
//!
//! Several sample checks read the line in front of a match (where it starts,
//! how many quotes or backticks it holds) or look ahead along it. Asking
//! those questions of the raw text costs time in proportion to the line, so
//! a single long line full of matches, such as minified Markdown or a JSON
//! document on one line, took time quadratic in its length. The tally here
//! answers the same questions from counts gathered once per line, so each
//! match costs the same however long its line is. Every answer equals the one
//! a rescan of the text would give.

use std::cell::Cell;
use std::collections::HashMap;

/// Counts over the current line up to a position the scan has reached.
/// Only ASCII marks are counted, so a byte walk sees the same marks a walk
/// over characters does.
#[derive(Default)]
pub(crate) struct LineTally {
    /// The byte up to which the text has been read.
    position: usize,
    /// Just after the last `\r` or `\n` before `position`.
    line_start: usize,
    /// Just after the last `\n` before `position`.
    feed_start: usize,
    double_quotes: usize,
    backticks: usize,
    last_backtick: Option<usize>,
    /// Backtick runs on the line that a different character has closed,
    /// counted by length.
    closed_runs: HashMap<usize, usize>,
    /// The backtick run that ends at `position`, if any.
    open_run: usize,
    /// The last `,` or `;` search: where the line it searched ended, where
    /// the search started and what it found.
    separator: Cell<Option<(usize, usize, Option<usize>)>>,
    /// Where the line ended and the start of its last run with the shape of a
    /// secret, once a check has asked for it. A match on a line cut short at
    /// a closing code span sees a shorter line, so each answer is kept with
    /// the line end it was read up to.
    shaped_run: Cell<Option<(usize, Option<usize>)>>,
}

impl LineTally {
    /// Reads `text` from where the tally stopped up to `to`. Positions only
    /// move forward; a scan reads its matches in order.
    pub(crate) fn advance(&mut self, text: &str, to: usize) {
        if to <= self.position {
            return;
        }
        for (offset, byte) in text.as_bytes()[self.position..to].iter().enumerate() {
            let at = self.position + offset;
            match byte {
                b'\n' | b'\r' => {
                    self.line_start = at + 1;
                    if *byte == b'\n' {
                        self.feed_start = at + 1;
                    }
                    self.double_quotes = 0;
                    self.backticks = 0;
                    self.last_backtick = None;
                    self.closed_runs.clear();
                    self.open_run = 0;
                    self.separator.set(None);
                    self.shaped_run.set(None);
                    continue;
                }
                b'"' => self.double_quotes += 1,
                b'`' => {
                    self.backticks += 1;
                    self.last_backtick = Some(at);
                    self.open_run += 1;
                    continue;
                }
                _ => {}
            }
            self.close_run();
        }
        self.position = to;
    }

    fn close_run(&mut self) {
        if self.open_run > 0 {
            *self.closed_runs.entry(self.open_run).or_default() += 1;
            self.open_run = 0;
        }
    }
}

/// One match seen with the facts of its line. `text` is the whole text the
/// match was found in, the match spans `start..end`, and its line ends at
/// `line_end`.
pub(crate) struct LineView<'a> {
    text: &'a str,
    start: usize,
    end: usize,
    line_end: usize,
    tally: &'a LineTally,
}

impl<'a> LineView<'a> {
    /// `tally` must have read `text` up to exactly `start`.
    pub(crate) fn new(
        text: &'a str,
        start: usize,
        end: usize,
        line_end: usize,
        tally: &'a LineTally,
    ) -> Self {
        debug_assert_eq!(tally.position, start);
        Self {
            text,
            start,
            end,
            line_end,
            tally,
        }
    }

    /// The text on the match's line in front of it, after the last `\r` or
    /// `\n`.
    pub(crate) fn line_before(&self) -> &'a str {
        &self.text[self.tally.line_start..self.start]
    }

    /// The text in front of the match after the last `\n` only, so a lone
    /// `\r` does not end it.
    pub(crate) fn feed_line_before(&self) -> &'a str {
        &self.text[self.tally.feed_start..self.start]
    }

    /// The text after the match up to the end of its line.
    pub(crate) fn rest_of_line(&self) -> &'a str {
        &self.text[self.end..self.line_end]
    }

    /// The text after the match's line, with its line break.
    pub(crate) fn below(&self) -> &'a str {
        &self.text[self.line_end..]
    }

    /// The number of `"` in the line before the match followed by `extra`.
    pub(crate) fn double_quotes_with(&self, extra: &str) -> usize {
        self.tally.double_quotes + extra.matches('"').count()
    }

    /// The number of backtick runs exactly `length` long in the line before
    /// the match followed by `extra`. A run is a maximal stretch of backticks,
    /// so one that the line ends with may go on into `extra`.
    pub(crate) fn backtick_runs_with(&self, extra: &str, length: usize) -> usize {
        let mut count = self
            .tally
            .closed_runs
            .get(&length)
            .copied()
            .unwrap_or_default();
        let mut run = self.tally.open_run;
        for byte in extra.bytes() {
            if byte == b'`' {
                run += 1;
                continue;
            }
            if run == length {
                count += 1;
            }
            run = 0;
        }
        if run == length {
            count += 1;
        }
        count
    }

    /// The number of backticks in the line before the match, and the
    /// character in front of the last one when there is one.
    pub(crate) fn backticks_before(&self) -> (usize, Option<Option<char>>) {
        let last = self
            .tally
            .last_backtick
            .map(|at| self.text[self.tally.line_start..at].chars().next_back());
        (self.tally.backticks, last)
    }

    /// The offset of the first `,` or `;` in `rest`, which must end where the
    /// match's line ends, as the text after the match and anything a check
    /// trims from its front do. Other text is searched directly.
    pub(crate) fn separator_in(&self, rest: &str) -> Option<usize> {
        let Some(from) = self.offset_of_line_tail(rest) else {
            return rest.find([',', ';']);
        };
        if let Some((line_end, searched, found)) = self.tally.separator.get() {
            if line_end == self.line_end && searched <= from && found.is_none_or(|at| from <= at) {
                return found.map(|at| at - from);
            }
        }
        let found = rest.find([',', ';']).map(|at| from + at);
        self.tally.separator.set(Some((self.line_end, from, found)));
        found.map(|at| at - from)
    }

    /// Whether `rest`, which must end where the match's line ends, holds a
    /// run of characters that `is_run` builds and `shaped` accepts. The line
    /// is read once and its last such run kept, so every call must pass the
    /// same two rules. Other text is searched directly.
    pub(crate) fn holds_run(
        &self,
        rest: &str,
        is_run: impl Fn(char) -> bool + Copy,
        shaped: impl Fn(&str) -> bool + Copy,
    ) -> bool {
        let direct = |text: &str| text.split(|mark| !is_run(mark)).any(shaped);
        let Some(from) = self.offset_of_line_tail(rest) else {
            return direct(rest);
        };
        // The first run of `rest` may be the tail of a run that starts in
        // front of it; every later run is a whole run of the line.
        let first = rest.find(|mark| !is_run(mark)).unwrap_or(rest.len());
        if shaped(&rest[..first]) {
            return true;
        }
        self.last_shaped_run(is_run, shaped)
            .is_some_and(|start| start >= from + first)
    }

    fn last_shaped_run(
        &self,
        is_run: impl Fn(char) -> bool,
        shaped: impl Fn(&str) -> bool,
    ) -> Option<usize> {
        if let Some((line_end, found)) = self.tally.shaped_run.get() {
            if line_end == self.line_end {
                return found;
            }
        }
        let line = &self.text[self.tally.line_start..self.line_end];
        let mut found = None;
        let mut run_start = None;
        for (at, character) in line.char_indices() {
            if is_run(character) {
                run_start.get_or_insert(at);
            } else if let Some(begin) = run_start.take() {
                if shaped(&line[begin..at]) {
                    found = Some(begin);
                }
            }
        }
        if let Some(begin) = run_start {
            if shaped(&line[begin..]) {
                found = Some(begin);
            }
        }
        let found = found.map(|begin| self.tally.line_start + begin);
        self.tally.shaped_run.set(Some((self.line_end, found)));
        found
    }

    /// Where `tail` starts in the text when it is a suffix of the match's
    /// line that starts after the match's line begins.
    fn offset_of_line_tail(&self, tail: &str) -> Option<usize> {
        let from = self.line_end.checked_sub(tail.len())?;
        (from >= self.tally.line_start
            && self.text.is_char_boundary(from)
            && std::ptr::eq(self.text[from..self.line_end].as_ptr(), tail.as_ptr()))
        .then_some(from)
    }
}

#[cfg(test)]
impl<'a> LineView<'a> {
    /// The same match on its line cut short at `line_end`.
    fn cut_at(&self, line_end: usize) -> Self {
        Self::new(self.text, self.start, self.end, line_end, self.tally)
    }
}

/// A match with its own copy of the text around it, for tests that call a
/// check directly.
#[cfg(test)]
pub(crate) struct OwnedLine {
    text: String,
    start: usize,
    end: usize,
    tally: LineTally,
}

#[cfg(test)]
impl OwnedLine {
    pub(crate) fn new(preceding: &str, matched: &str, rest_of_line: &str) -> Self {
        let text = format!("{preceding}{matched}{rest_of_line}");
        let start = preceding.len();
        let mut tally = LineTally::default();
        tally.advance(&text, start);
        Self {
            end: start + matched.len(),
            start,
            text,
            tally,
        }
    }

    pub(crate) fn view(&self) -> LineView<'_> {
        LineView::new(
            &self.text,
            self.start,
            self.end,
            self.text.len(),
            &self.tally,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::OwnedLine;

    fn word(mark: char) -> bool {
        mark.is_ascii_alphanumeric()
    }

    fn long(run: &str) -> bool {
        run.len() >= 4
    }

    #[test]
    fn tally_answers_what_a_rescan_of_the_line_gives() {
        let line = OwnedLine::new("first \"line\"\r\nsay ``a`` and \"b", "KEY=", "x, y; z");
        let view = line.view();
        assert_eq!(view.line_before(), "say ``a`` and \"b");
        assert_eq!(view.feed_line_before(), "say ``a`` and \"b");
        assert_eq!(view.double_quotes_with("\"k"), 2);
        assert_eq!(view.backtick_runs_with("", 2), 2);
        assert_eq!(view.backtick_runs_with("`", 1), 1);
        assert_eq!(view.backtick_runs_with("`", 3), 0);
        let rest = view.rest_of_line();
        assert_eq!(view.separator_in(rest), Some(1));
        assert_eq!(view.separator_in(&rest[2..]), Some(2));
        assert_eq!(view.separator_in(&rest[5..]), None);
        assert_eq!(view.separator_in("a;b"), Some(1));

        let lone = OwnedLine::new("one\rtwo `", "KEY=", "");
        let view = lone.view();
        assert_eq!(view.line_before(), "two `");
        assert_eq!(view.feed_line_before(), "one\rtwo `");
        assert_eq!(view.backtick_runs_with("", 1), 1);
        assert_eq!(view.backtick_runs_with("`x", 2), 1);
        assert_eq!(view.backticks_before(), (1, Some(Some(' '))));
    }

    #[test]
    fn a_line_cut_short_is_answered_apart_from_the_whole_line() {
        let line = OwnedLine::new("lead ", "KEY=", "ab, abcdef");
        let whole = line.view();
        assert_eq!(whole.separator_in(whole.rest_of_line()), Some(2));
        assert!(whole.holds_run(whole.rest_of_line(), word, long));
        let cut = whole.cut_at(whole.end + 2);
        assert_eq!(cut.rest_of_line(), "ab");
        assert_eq!(cut.separator_in(cut.rest_of_line()), None);
        assert!(!cut.holds_run(cut.rest_of_line(), word, long));
        assert_eq!(whole.separator_in(whole.rest_of_line()), Some(2));
        assert!(whole.holds_run(whole.rest_of_line(), word, long));
    }

    #[test]
    fn shaped_runs_match_a_split_of_the_rest() {
        for rest in ["ab abcd", "abcd ab", "ab-cd", "", "abcdef", "x abcde y"] {
            for cut in 0..=rest.len() {
                let line = OwnedLine::new("lead abcdef ", "KEY=", rest);
                let view = line.view();
                let tail = &view.rest_of_line()[cut..];
                let expected = tail.split(|mark: char| !word(mark)).any(long);
                assert_eq!(view.holds_run(tail, word, long), expected, "{rest:?} {cut}");
            }
        }
    }
}
