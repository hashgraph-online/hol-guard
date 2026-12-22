//! How the shell reads each character of a command, for the settings reader.

use super::super::{listed, KEYWORDS};
use crate::shell_structure::extract_heredocs;

/// Words that run text as shell code, or that can set or hide a name without
/// spelling an assignment this reader follows.
const REBINDERS: &str = "alias emulate eval function getopts source trap unalias vared zmodload \
    zparseopts zregexparse zstyle";

/// How the shell reads one character.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Kind {
    Bare,
    Double,
    /// Single quotes, an escape, a comment or a heredoc body: nothing expands
    /// here that this reader writes out.
    Closed,
    /// A backslash and the line break it joins.
    Joined,
}

pub(super) struct Scan {
    pub(super) chars: Vec<char>,
    pub(super) kinds: Vec<Kind>,
    /// How many parentheses enclose each character.
    pub(super) nested: Vec<usize>,
}

pub(super) fn name_char(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_'
}

pub(super) fn ends_statement(character: char) -> bool {
    matches!(character, ';' | '&' | '|' | '\n')
}

impl Scan {
    pub(super) fn read(command: &str) -> Option<Self> {
        let heredocs = extract_heredocs(command);
        // `<<` inside arithmetic is a shift, not a heredoc.
        if command.contains("<<") && command.contains("((") {
            return None;
        }
        let chars: Vec<char> = command.chars().collect();
        let mut kinds = Vec::with_capacity(chars.len());
        let mut nested = Vec::with_capacity(chars.len());
        // An open double quote or parenthesis, innermost last.
        let mut open: Vec<char> = Vec::new();
        let mut at = 0;
        while at < chars.len() {
            let depth = open.iter().filter(|&&c| c == '(').count();
            let quoted = open.last() == Some(&'"');
            let next = chars.get(at + 1).copied();
            let mut width = 1;
            let mut kind = if quoted { Kind::Double } else { Kind::Bare };
            if let Some(body) = heredocs
                .iter()
                .find(|heredoc| heredoc.body_start == at && heredoc.end > at)
            {
                kind = Kind::Closed;
                width = body.end - at;
            } else {
                match chars[at] {
                    '`' => return None,
                    '\\' => {
                        kind = if next == Some('\n') {
                            Kind::Joined
                        } else {
                            Kind::Closed
                        };
                        width = 2;
                    }
                    '$' if next == Some('$') => {
                        kind = Kind::Closed;
                        width = 2;
                    }
                    '$' if !quoted && matches!(next, Some('\'' | '"')) => return None,
                    '$' if next == Some('{') => {
                        let close = chars[at..].iter().position(|&c| c == '}')?;
                        if chars[at..at + close]
                            .iter()
                            .any(|c| matches!(c, '\'' | '"' | '\\' | '`'))
                        {
                            return None;
                        }
                    }
                    '$' if quoted && next == Some('(') => {
                        open.push('(');
                        width = 2;
                    }
                    '"' if quoted => {
                        open.pop();
                    }
                    '"' => open.push('"'),
                    '\'' if !quoted => {
                        let close = chars[at + 1..].iter().position(|&c| c == '\'')?;
                        kind = Kind::Closed;
                        width = close + 2;
                    }
                    '(' if !quoted => open.push('('),
                    ')' if open.last() == Some(&'(') => {
                        open.pop();
                    }
                    '#' if !quoted
                        && (at == 0
                            || chars[at - 1].is_whitespace()
                            || ends_statement(chars[at - 1])
                            || chars[at - 1] == '(') =>
                    {
                        kind = Kind::Closed;
                        width = chars[at..]
                            .iter()
                            .position(|&c| c == '\n')
                            .unwrap_or(chars.len() - at);
                    }
                    _ => {}
                }
            }
            let end = (at + width).min(chars.len());
            for _ in at..end {
                kinds.push(kind);
                nested.push(depth);
            }
            at = end;
        }
        open.is_empty().then_some(Self {
            chars,
            kinds,
            nested,
        })
    }

    pub(super) fn bare(&self, at: usize) -> bool {
        self.kinds[at] == Kind::Bare
    }

    /// Whether a blank separates words at `at`.
    pub(super) fn blank(&self, at: usize) -> bool {
        self.kinds[at] == Kind::Joined
            || (self.bare(at) && self.chars[at].is_whitespace() && self.chars[at] != '\n')
    }

    pub(super) fn text(&self, start: usize, end: usize) -> String {
        self.chars[start..end].iter().collect()
    }

    /// The words between two positions, split at unquoted blanks.
    pub(super) fn words(&self, start: usize, end: usize) -> Vec<(usize, usize)> {
        let mut words = Vec::new();
        let mut from = None;
        for at in start..end {
            if self.blank(at) {
                if let Some(from) = from.take() {
                    words.push((from, at));
                }
            } else if from.is_none() {
                from = Some(at);
            }
        }
        words.extend(from.map(|from| (from, end)));
        words
    }

    /// Whether the command holds a word that could change a name out of this
    /// reader's sight, wherever it stands outside quotes.
    pub(super) fn rebinds(&self) -> bool {
        let mut word = String::new();
        let mut leads = true;
        for at in 0..=self.chars.len() {
            let plain = at < self.chars.len()
                && self.bare(at)
                && (name_char(self.chars[at]) || matches!(self.chars[at], '.' | '-' | '/'));
            if plain {
                word.push(self.chars[at]);
                continue;
            }
            if !word.is_empty() {
                if listed(REBINDERS, &word) || (leads && word == ".") {
                    return true;
                }
                leads = listed(KEYWORDS, &word) || word == "command" || word == "builtin";
                word.clear();
            }
            if at < self.chars.len()
                && self.bare(at)
                && (ends_statement(self.chars[at]) || self.chars[at] == '(')
            {
                leads = true;
            }
        }
        false
    }
}
