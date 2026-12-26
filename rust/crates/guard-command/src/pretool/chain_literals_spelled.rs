//! A command in the plainest spelling of the same words.
//!
//! The shell reads `$'a\tb'` as a quoted word with a tab in it, `py$` as a
//! word that ends in a dollar sign, `HEAD^{commit}` as those characters,
//! `id=${path##*/}` as `id="${path##*/}"`, and `command git` as `git`. The
//! readers that decide what a command runs follow only the second spelling of
//! each, so the first one failed evaluation and was blocked with no approval
//! left to give it.
//!
//! Every rewrite here keeps the words the shell ends up with. The text it
//! gives is judged by the whole evaluator, and what this reader does not
//! follow stays as it was written.

use super::super::{listed, KEYWORDS};
use super::scan::{ends_statement, name_char, Kind, Scan};
use super::MAX_COMMAND_CHARS;
use crate::shell_structure::extract_heredocs;

/// Programs that run the command their later words spell.
const LAUNCHERS: &[&str] = &[
    "ash", "bash", "builtin", "command", "dash", "doas", "env", "eval", "exec", "fish", "ionice",
    "ksh", "mksh", "nice", "nohup", "setsid", "sh", "stdbuf", "sudo", "time", "timeout", "xargs",
    "zsh",
];

/// A stretch of the text and what is written in its place.
type Edit = (usize, usize, String);

/// The command with each form above in its plain spelling, or `None` when it
/// holds none of them or cannot be followed.
pub(super) fn plainly(command: &str) -> Option<String> {
    if command.len() > MAX_COMMAND_CHARS
        || !(command.contains(['$', '^', '@']) || command.contains("command "))
    {
        return None;
    }
    let scan = Scan::read(command)?;
    if !scan.heredocs_are_read(command) {
        return None;
    }
    let mut edits: Vec<Edit> = Vec::new();
    for &(start, end) in &scan.dollar_quotes {
        edits.push((start, end, single_quoted(&scan.text(start + 2, end - 1))?));
    }
    for at in 0..scan.chars.len() {
        let edit = scan
            .ending_dollar(at)
            .or_else(|| scan.literal_braces(at))
            .or_else(|| scan.split_flag(at))
            .or_else(|| scan.lookup_modifier(at));
        edits.extend(edit);
    }
    edits.sort_by_key(|edit| edit.0);
    for at in 0..scan.chars.len() {
        if let Some((start, end)) = scan.trimmed_assignment(at) {
            // A value that holds another of these forms is left alone.
            if !edits.iter().any(|edit| edit.0 < end && edit.1 > start) {
                edits.push((start, start, "\"".to_owned()));
                edits.push((end, end, "\"".to_owned()));
            }
        }
    }
    if edits.is_empty() {
        return None;
    }
    edits.sort_by_key(|edit| edit.0);
    let mut out = String::with_capacity(command.len());
    let mut from = 0;
    for (start, end, text) in edits {
        if start < from {
            return None;
        }
        out.extend(&scan.chars[from..start]);
        out.push_str(&text);
        from = end;
    }
    out.extend(&scan.chars[from..]);
    (out.len() <= MAX_COMMAND_CHARS).then_some(out)
}

/// The body of a `$'…'` word as a single-quoted one. An escape that spells a
/// character anyone would simply type hides what the word says, as in
/// `$'\x64ocker'`, so it leaves the whole command as it was.
fn single_quoted(body: &str) -> Option<String> {
    let mut out = String::from("'");
    let mut chars = body.chars().peekable();
    while let Some(character) = chars.next() {
        if character != '\\' {
            out.push(character);
            continue;
        }
        let plain = match chars.next()? {
            'n' => '\n',
            't' => '\t',
            'r' => '\r',
            'a' => '\u{7}',
            'b' => '\u{8}',
            'v' => '\u{b}',
            'f' => '\u{c}',
            'e' | 'E' => '\u{1b}',
            '\'' => {
                out.push_str("'\\''");
                continue;
            }
            kept @ ('\\' | '"') => kept,
            'x' => control(&mut chars, 0, 2, 16)?,
            first @ '0'..='7' => control(&mut chars, first.to_digit(8)?, 2, 8)?,
            // bash keeps the backslash of an escape it does not know, and zsh
            // drops it.
            _ => return None,
        };
        out.push(plain);
    }
    out.push('\'');
    Some(out)
}

/// The control character a numeric escape spells, `None` for any other.
fn control(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    first: u32,
    digits: usize,
    radix: u32,
) -> Option<char> {
    let mut value = first;
    for _ in 0..digits {
        let Some(digit) = chars.peek().and_then(|c| c.to_digit(radix)) else {
            break;
        };
        value = value * radix + digit;
        chars.next();
    }
    // A zero ends the word early in bash and not in zsh.
    char::from_u32(value).filter(|c| c.is_ascii_control() && *c != '\0')
}

impl Scan {
    /// Whether every heredoc's body is known. `<<\EOF` opens one the heredoc
    /// reader does not follow, and its body would be edited as shell text.
    fn heredocs_are_read(&self, command: &str) -> bool {
        let angle =
            |at: usize| self.chars.get(at) == Some(&'<') && self.kinds.get(at) == Some(&Kind::Bare);
        let opened = (0..self.chars.len())
            .filter(|&at| {
                angle(at) && angle(at + 1) && !angle(at + 2) && (at == 0 || !angle(at - 1))
            })
            .count();
        let heredocs = extract_heredocs(command);
        // A delimiter after a line that ends in a backslash belongs to that
        // line, so such a body may go on past where the reader ends it.
        // An operator split by a continued line opens one neither count sees.
        opened == heredocs.len()
            && !command.contains("<\\\n")
            && !heredocs
                .iter()
                .any(|heredoc| !heredoc.quoted && heredoc.body.contains("\\\n"))
    }

    /// Whether `at` stands after the `=~` of an open `[[`, where quotes turn
    /// a pattern into plain text.
    fn in_pattern(&self, at: usize) -> bool {
        let pair = |index: usize, text: &str| {
            index + 1 < at
                && self.bare(index)
                && self.bare(index + 1)
                && self.text(index, index + 2) == text
        };
        let (mut test, mut pattern) = (false, false);
        for index in 0..at {
            if pair(index, "[[") && self.blank(index + 2) {
                if test {
                    // A test inside a test: which `]]` ends which is not read.
                    return true;
                }
                (test, pattern) = (true, false);
            } else if test && pair(index, "]]") && self.blank(index - 1) {
                test = false;
            } else if test && pair(index, "=~") {
                pattern = true;
            }
        }
        test && pattern
    }

    /// `py$` at the end of a word: nothing follows for the shell to expand.
    fn ending_dollar(&self, at: usize) -> Option<Edit> {
        let word = |index: usize| self.bare(index) && name_char(self.chars[index]);
        let ends = |index: usize| {
            self.blank(index)
                || (self.bare(index)
                    && (ends_statement(self.chars[index]) || self.chars[index] == ')'))
        };
        (self.bare(at)
            && self.chars[at] == '$'
            && at > 0
            && word(at - 1)
            && (at + 1 == self.chars.len() || ends(at + 1))
            && !self.in_parameter(at)
            && !self.in_pattern(at)
            && !self.delimits_heredoc(at))
        .then(|| (at, at + 1, "'$'".to_owned()))
    }

    /// `HEAD^{commit}` or `main@{upstream}`: braces around one plain word
    /// hold no list and no range, so the shell keeps them.
    fn literal_braces(&self, at: usize) -> Option<Edit> {
        let follows = at > 0 && self.bare(at - 1) && matches!(self.chars[at - 1], '^' | '@');
        if !follows || !self.bare(at) || self.chars[at] != '{' {
            return None;
        }
        let close = (at + 1..self.chars.len())
            .find(|&index| !(self.bare(index) && name_char(self.chars[index])))?;
        (close > at + 1
            && self.bare(close)
            && self.chars[close] == '}'
            && !self.in_parameter(at)
            && !self.in_pattern(at)
            && !self.delimits_heredoc(at))
        .then(|| (at, close + 1, format!("'{}'", self.text(at, close + 1))))
    }

    /// The `=` of zsh's `${=name}`, which asks for the splitting every
    /// unquoted expansion is already read with.
    fn split_flag(&self, at: usize) -> Option<Edit> {
        if !(self.bare(at) && self.text(at, (at + 3).min(self.chars.len())) == "${=") {
            return None;
        }
        let close = (at + 3..self.chars.len()).find(|&index| !name_char(self.chars[index]))?;
        (close > at + 3 && !self.chars[at + 3].is_ascii_digit() && self.chars[close] == '}')
            .then(|| (at + 2, at + 3, String::new()))
    }

    /// `command` before a program's name. It passes over a function or an
    /// alias of that name, so it stays when the text defines either. It stays
    /// before a program that runs another one too: a launcher behind a
    /// launcher is stopped as it is written.
    fn lookup_modifier(&self, at: usize) -> Option<Edit> {
        const MODIFIER: &str = "command ";
        let end = at + MODIFIER.len();
        if end >= self.chars.len()
            || !self.bare(at)
            || self.text(at, end) != MODIFIER
            || !self.starts_command(at, true)
            || !(self.bare(end) && self.chars[end].is_ascii_lowercase())
            || self.in_parameter(at)
        {
            return None;
        }
        let program: String = self.chars[end..]
            .iter()
            .take_while(|c| !c.is_whitespace())
            .collect();
        // `env>out` and `sh''` are launchers in another spelling.
        let program = program.trim_end_matches([';', '&', '|', ')']);
        let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+');
        if LAUNCHERS.contains(&program) || !program.chars().all(plain) {
            return None;
        }
        // `a''lias` is `alias`, and so is `a$'li'as`.
        if self.chars.windows(2).any(|pair| pair == ['$', '\'']) {
            return None;
        }
        let text: String = self
            .chars
            .iter()
            .filter(|c| !matches!(c, '\'' | '"' | '\\' | '\n'))
            .collect();
        let defines = text
            .split('(')
            .skip(1)
            .any(|after| after.trim_start().starts_with(')'))
            || ["alias", "aliases", "function", "functions"]
                .iter()
                .any(|word| text.contains(word));
        (!defines).then(|| (at, end, String::new()))
    }

    /// The value of `id=${path##*/}` where it starts a statement. An
    /// assignment never splits its value, so quoting it changes nothing.
    fn trimmed_assignment(&self, at: usize) -> Option<(usize, usize)> {
        if !self.bare(at) || !name_char(self.chars[at]) || !self.starts_command(at, false) {
            return None;
        }
        let equals = (at..self.chars.len())
            .find(|&index| !(self.bare(index) && name_char(self.chars[index])))?;
        let start = equals + 1;
        if !(self.bare(equals) && self.chars[equals] == '=') || self.chars[at].is_ascii_digit() {
            return None;
        }
        let end = (start..self.chars.len())
            .find(|&index| {
                self.blank(index)
                    || (self.bare(index)
                        && (ends_statement(self.chars[index]) || self.chars[index] == ')'))
            })
            .unwrap_or(self.chars.len());
        let value = self.text(start, end);
        // Quotes keep `~` from naming the home folder, and `$(` runs a program.
        let plain = (start..end).all(|index| self.bare(index))
            && !value.contains(['~', '(', '<', '>', '"', '\'', '\\'])
            && value.matches('{').count() == value.matches("${").count()
            && value.matches('{').count() == value.matches('}').count()
            && !self.in_parameter(at);
        (plain && value.starts_with("${") && value.contains(['#', '%', '/', ':', '-', '+']))
            .then_some((start, end))
    }

    /// Whether a statement starts at `at`: at the start of the text, or after
    /// an operator or a keyword that a statement follows.
    fn starts_command(&self, at: usize, substituted: bool) -> bool {
        let Some(before) = (0..at).rev().find(|&index| !self.blank(index)) else {
            return true;
        };
        if !self.bare(before) {
            return false;
        }
        if ends_statement(self.chars[before]) {
            // `>&` and `>|` belong to a redirect.
            return before == 0
                || !matches!(self.chars[before - 1], '<' | '>')
                || !self.bare(before - 1);
        }
        if self.chars[before] == '(' {
            // Not the second one of `((`, where the text is arithmetic.
            return substituted && (before == 0 || self.chars[before - 1] != '(');
        }
        if before + 1 == at {
            return false;
        }
        let start = (0..before)
            .rev()
            .find(|&index| {
                self.blank(index) || (self.bare(index) && !self.chars[index].is_ascii_lowercase())
            })
            .map_or(0, |index| index + 1);
        let word = self.text(start, before + 1);
        listed(KEYWORDS, &word)
            && matches!(
                word.as_str(),
                "do" | "then" | "else" | "elif" | "if" | "while" | "until"
            )
            && self.starts_command(start, substituted)
    }
}

#[cfg(test)]
#[path = "chain_literals_spelled_tests.rs"]
mod tests;
