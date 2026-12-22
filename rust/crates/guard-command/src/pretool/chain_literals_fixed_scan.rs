//! How the shell reads each character of a command, for the settings reader.

use super::super::{identifier, listed, KEYWORDS};
use crate::shell_structure::extract_heredocs;

/// Words that run text as shell code, or that can set or hide a name without
/// spelling an assignment this reader follows.
const REBINDERS: &str = "alias emulate enable eval fc function getopts source strftime sysread \
    trap unalias vared zmodload zparseopts zregexparse zstat zstyle";
/// Builtins that bind the names their operands spell.
const BINDERS: &str = "declare export float integer let local mapfile private read readarray \
    readonly typeset unset";
/// Builtins that bind a name only when an option asks for it.
const OPTION_BINDERS: &str = "print printf wait";

/// Whether a value would turn the word it is written over into one of the
/// builtins this reader refuses.
pub(super) fn binds(word: &str) -> bool {
    [REBINDERS, BINDERS, OPTION_BINDERS]
        .iter()
        .any(|words| listed(words, word))
        || word == "."
}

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

fn breaks_word(character: char) -> bool {
    ends_statement(character) || matches!(character, ' ' | '\t' | '(' | ')' | '<' | '>')
}

/// Whether a word starts after the characters read so far. An escaped blank
/// is part of its word, so `x\ #` opens no comment.
fn starts_word(chars: &[char], kinds: &[Kind]) -> bool {
    (0..kinds.len())
        .rev()
        .find(|&at| kinds[at] != Kind::Joined)
        .is_none_or(|at| kinds[at] == Kind::Bare && breaks_word(chars[at]))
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
        // A heredoc body ends its line, so a word starts after it.
        let mut after_heredoc = false;
        // Whether a `${...}` read so far holds another expansion, so where it
        // closes is not known.
        let mut operand_expands = false;
        while at < chars.len() {
            let depth = open.iter().filter(|&&c| c == '(').count();
            let quoted = open.last() == Some(&'"');
            let next = chars.get(at + 1).copied();
            let mut width = 1;
            let mut kind = if quoted { Kind::Double } else { Kind::Bare };
            let body = heredocs
                .iter()
                .find(|heredoc| heredoc.body_start == at && heredoc.end > at);
            if let Some(body) = body {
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
                        let body = &chars[at..at + close];
                        // `#` after a word break is text in an operand, and
                        // reading it as a comment would hide the statements
                        // after the brace.
                        let comment = body
                            .windows(2)
                            .any(|pair| pair[1] == '#' && breaks_word(pair[0]));
                        // An expansion inside the operand ends before it does.
                        operand_expands |= body[1..].contains(&'$');
                        if comment || body.iter().any(|c| matches!(c, '\'' | '"' | '\\' | '`')) {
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
                    '#' if !quoted && (after_heredoc || starts_word(&chars, &kinds)) => {
                        if operand_expands {
                            return None;
                        }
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
            after_heredoc = body.is_some();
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

    /// Whether a blank separates words at `at`. A joined line break is only as
    /// much of a gap as the blanks beside it: `T=ls\` before `X=rm` is one word.
    pub(super) fn blank(&self, at: usize) -> bool {
        let space = |at: usize| self.bare(at) && matches!(self.chars[at], ' ' | '\t');
        let joined = |at: &usize| self.kinds[*at] == Kind::Joined;
        if !joined(&at) {
            return space(at);
        }
        (0..at).rev().find(|at| !joined(at)).is_some_and(space)
            || (at..self.chars.len())
                .find(|at| !joined(at))
                .is_some_and(space)
    }

    /// Whether `at` stands inside an open `${...}`, where the text around it
    /// is an operator's and not a word.
    pub(super) fn in_parameter(&self, at: usize) -> bool {
        let mut depth = 0usize;
        for index in (0..at).filter(|&index| self.kinds[index] != Kind::Closed) {
            match self.chars[index] {
                '{' if index > 0 && self.chars[index - 1] == '$' => depth += 1,
                '}' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        depth > 0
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

    /// Whether the command holds something that could change a name out of
    /// this reader's sight: code it runs from text, or a builtin or operator
    /// that binds a name the text does not spell.
    pub(super) fn rebinds(&self) -> bool {
        let text: String = self.chars.iter().collect();
        if text.contains("${!") || text.contains("${(") {
            return true;
        }
        let computed = |rest: &str| rest.split("))").next().unwrap_or(rest).contains('$');
        if text.split("((").skip(1).any(computed) {
            return true;
        }
        // The words read so far of the statement open at each depth.
        let mut open: Vec<Vec<String>> = vec![vec![String::new()]];
        for at in 0..self.chars.len() {
            let depth = self.nested[at];
            while open.len() > depth + 1 {
                if open.pop().is_some_and(|words| statement_rebinds(&words)) {
                    return true;
                }
            }
            while open.len() < depth + 1 {
                open.push(vec![String::new()]);
            }
            let words = &mut open[depth];
            let character = self.chars[at];
            // The second character of `>&` and `>|` belongs to the redirect.
            let redirects = matches!(character, '&' | '|')
                && at > 0
                && self.bare(at - 1)
                && matches!(self.chars[at - 1], '<' | '>');
            if self.bare(at) && !redirects && (ends_statement(character) || character == ')') {
                if statement_rebinds(&std::mem::replace(words, vec![String::new()])) {
                    return true;
                }
            } else if self.blank(at) {
                words.push(String::new());
            } else if let Some(word) = words.last_mut() {
                word.push(character);
            }
        }
        open.iter().any(|words| statement_rebinds(words))
    }
}

/// For a word that starts with a redirect, whether its target is the next word.
fn redirect(word: &str) -> Option<bool> {
    let operator = word.trim_start_matches(|c: char| c.is_ascii_digit());
    let named = operator
        .strip_prefix('{')
        .and_then(|rest| rest.split_once('}'))
        .filter(|(name, _)| identifier(name))
        .map_or(operator, |(_, rest)| rest);
    let target = named.trim_start_matches(['<', '>', '|', '&']);
    // `<<-` is an operator, while the `-` of `2>&-` closes a descriptor.
    named
        .starts_with(['<', '>'])
        .then(|| target.is_empty() || named == "<<-")
}

fn statement_rebinds(words: &[String]) -> bool {
    let plain: Vec<String> = words
        .iter()
        .map(|word| word.replace(['\'', '"', '\\', '\n'], ""))
        .collect();
    let words: Vec<(&String, &String)> = words
        .iter()
        .zip(&plain)
        .filter(|(word, _)| !word.is_empty())
        .collect();
    let assigns = |word: &str| {
        word.split_once('=')
            .is_some_and(|(name, _)| identifier(name.trim_end_matches('+')))
    };
    // A redirect may stand before the command it belongs to, with its target
    // in the same word or the next: `2>/dev/null . x.sh` still reads `x.sh`.
    let mut target = false;
    let leads = words.iter().find(|(word, plain)| {
        if std::mem::take(&mut target) {
            return false;
        }
        if let Some(open) = redirect(word) {
            target = open;
            return false;
        }
        !(assigns(word)
            || listed(KEYWORDS, plain)
            || matches!(plain.as_str(), "command" | "builtin" | "exec" | "time"))
    });
    leads.is_some_and(|(_, plain)| *plain == ".")
        || words.iter().enumerate().any(|(index, (_, plain))| {
            let rest = &words[index + 1..];
            if listed(BINDERS, plain) {
                rest.iter().any(|(word, plain)| {
                    (word.contains('$') && !assigns(word))
                        || (plain.starts_with('-') && plain.contains('n'))
                })
            } else if listed(OPTION_BINDERS, plain) {
                rest.iter()
                    .take_while(|(_, plain)| *plain != "--")
                    .enumerate()
                    .any(|(at, (_, plain))| {
                        (at == 0 && plain.starts_with('$'))
                            || plain.starts_with("-v")
                            || (plain.starts_with('-') && at == 0)
                    })
            } else {
                listed(REBINDERS, plain)
            }
        })
}
