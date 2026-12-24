//! A command with its plain names written out.
//!
//! `PY=/srv/app/.venv/bin/python; $PY -m pytest -q` runs what
//! `/srv/app/.venv/bin/python -m pytest -q` runs. Where no reader could follow
//! the name, the first form blocked outright with no approval left to give,
//! while the second was reviewed. The text is therefore read once more with
//! every such name replaced by the value the command itself gives it, and the
//! whole evaluator judges that spelling (see `fixed::rejudge`). The answer is
//! never below a review, and a block of the written text stands.
//!
//! `fixed::written_out` reads the same settings above a loop or a heredoc. It
//! stops at the first word that could open a construct; this reader goes on
//! past it, for a smaller set of values.
//!
//! Only a name whose value cannot be in doubt is followed: it is set once, by
//! a statement of its own that always runs, to a literal without a character
//! the shell expands, and no other word of the text mentions it.
use super::super::shell_variable::ordinary_shell_variable;
use super::plain_checks::{
    changes_splitting, home_is_unchanged, only_read, plain, reads_as_written,
};
use super::plain_steps::Steps;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Longer texts keep their answer, and so does one that sets more names.
const MAX_TEXT_BYTES: usize = 64 * 1024;
const MAX_NAMES: usize = 32;
/// A value can hold others twice over, so both it and the text written with
/// it are bounded as they grow.
const MAX_VALUE_BYTES: usize = 4096;
const MAX_WRITTEN_BYTES: usize = 4 * MAX_TEXT_BYTES;

/// Words that open a compound command where a command may start, and those
/// that close one. A name set inside one may stay unset.
const OPENERS: &[&str] = &[
    "if", "for", "while", "until", "case", "select", "function", "repeat", "foreach", "coproc",
    "always",
];
const CLOSERS: &[&str] = &["fi", "done", "esac", "end"];
/// The other words that mean something only where the text spells them.
const WORDS: &[&str] = &["do", "then", "else", "elif", "in", "time"];

/// `text` with its plain names written out, or `None` when it holds none.
pub(super) fn written_out(text: &str, home: Option<&str>) -> Option<String> {
    if text.len() > MAX_TEXT_BYTES || !text.contains('$') || changes_splitting(text) {
        return None;
    }
    let written = read(text, home).filter(|reader| reader.changed)?.out;
    // A value may itself name a builtin that sets others.
    let again = read(&written, home)?;
    (!again.steps.unspelled()).then_some(written)
}

/// The text read to its end, or `None` when a construct is not followed or a
/// builtin may set a name the text does not spell.
fn read<'a>(text: &'a str, home: Option<&'a str>) -> Option<Reader<'a>> {
    let mut reader = Reader {
        text,
        home: home.filter(|_| home_is_unchanged(text)),
        at: 0,
        out: String::with_capacity(text.len()),
        values: BTreeMap::new(),
        listed: Vec::new(),
        depth: 0,
        starts: true,
        certain: true,
        sure: true,
        heredocs: Vec::new(),
        changed: false,
        steps: Steps::new(),
    };
    reader.read()?;
    (!reader.steps.rebinds()).then_some(reader)
}

struct Reader<'a> {
    text: &'a str,
    home: Option<&'a str>,
    at: usize,
    out: String,
    /// Each name followed, with its value and whether only an `&&` list
    /// behind the setting is sure to see it.
    values: BTreeMap<&'a str, (String, bool)>,
    /// The names set by the `&&` list being read.
    listed: Vec<&'a str>,
    /// Compound commands, groups and substitutions open at this point.
    depth: usize,
    /// Whether a command may start here.
    starts: bool,
    /// Whether every step of the `&&` list so far only set a name.
    certain: bool,
    /// Whether the command that starts here runs in this shell and is not an
    /// alternative to another.
    sure: bool,
    /// Heredocs opened on this line.
    heredocs: Vec<Heredoc>,
    changed: bool,
    steps: Steps,
}

struct Heredoc {
    delimiter: String,
    /// Opened with `<<-`, so leading tabs go.
    tabs: bool,
    /// The delimiter was quoted, so a backslash joins no lines.
    literal: bool,
}

impl<'a> Reader<'a> {
    fn rest(&self) -> &'a str {
        &self.text[self.at..]
    }

    fn copy(&mut self, bytes: usize) {
        self.out.push_str(&self.text[self.at..self.at + bytes]);
        self.at += bytes;
    }

    fn read(&mut self) -> Option<()> {
        let mut double = false;
        while let Some(character) = self.rest().chars().next() {
            let size = character.len_utf8();
            let (from, quoted) = (self.at, double);
            if self.rest().starts_with("\\\n") {
                self.joined_line(double)?;
                continue;
            }
            if self.starts && matches!(character, '\\' | '$' | '"' | '\'' | '(' | '{') {
                self.certain = false;
            }
            match character {
                '\\' => {
                    let next = self.rest()[1..].chars().next().map_or(0, char::len_utf8);
                    self.starts = false;
                    self.copy(1 + next);
                }
                '$' => {
                    self.starts = false;
                    self.dollar(double)?;
                }
                // Text in backticks is quoted by rules of its own.
                '`' => return None,
                '"' => {
                    double = !double;
                    self.starts = false;
                    self.copy(1);
                }
                _ if double => self.copy(size),
                '\'' => {
                    self.starts = false;
                    let close = self.rest()[1..].find('\'')?;
                    self.copy(close + 2);
                }
                '#' if self.opens_a_word() => {
                    let end = self.rest().find('\n').unwrap_or(self.rest().len());
                    self.copy(end);
                }
                '<' if self.rest().starts_with("<<<") => self.copy(3),
                '<' if self.rest().starts_with("<<") => self.heredoc()?,
                '\n' | ';' | '&' | '|' => self.operator(character)?,
                '(' | '{' if character == '(' || self.starts => {
                    self.depth += 1;
                    self.starts = true;
                    self.copy(1);
                }
                ')' => {
                    self.depth = self.depth.checked_sub(1)?;
                    self.starts = false;
                    self.copy(1);
                }
                '}' if self.starts => {
                    self.depth = self.depth.checked_sub(1)?;
                    self.starts = false;
                    self.copy(1);
                }
                ' ' | '\t' => self.copy(1),
                _ if self.starts => self.first_word()?,
                _ => self.copy(size),
            }
            self.steps
                .take(&self.text[from..self.at], quoted, self.starts);
        }
        (!double && self.depth == 0 && self.heredocs.is_empty()).then_some(())
    }

    /// A backslash and the line break it removes. A word or an operator
    /// spelled across one is not followed.
    fn joined_line(&mut self, double: bool) -> Option<()> {
        let before = &self.text[..self.at];
        let apart = before.is_empty()
            || before.ends_with(char::is_whitespace)
            || before.ends_with("&&")
            || before.ends_with("||")
            || self.rest()[2..].starts_with(char::is_whitespace);
        (double || apart).then(|| self.copy(2))
    }

    /// Whether an unquoted character here stands at the start of a word.
    fn opens_a_word(&self) -> bool {
        self.text[..self.at]
            .chars()
            .next_back()
            .is_none_or(|before| before.is_whitespace() || ";&|()".contains(before))
    }

    fn operator(&mut self, character: char) -> Option<()> {
        let rest = self.rest();
        let redirect = character == '&'
            && (rest.starts_with("&>") || self.text[..self.at].ends_with(['>', '<']));
        if redirect || (character == '|' && self.text[..self.at].ends_with('>')) {
            self.copy(1);
            return Some(());
        }
        // A line break after an operator, or on a blank line, ends nothing:
        // the operator before it still decides whether the next command runs.
        if character == '\n' && self.starts {
            self.copy(1);
            return self.bodies();
        }
        if rest.starts_with("&&") {
            self.sure = true;
            self.copy(2);
        } else {
            // What follows runs whether or not the settings before did.
            self.values.retain(|_, (_, listed)| !*listed);
            let piped = rest.starts_with("|&");
            // `A=1 && b & c`: the whole list ran in a shell of its own.
            if character == '&' {
                for name in std::mem::take(&mut self.listed) {
                    self.values.remove(name);
                }
            } else if self.depth == 0 && matches!(character, '\n' | ';') {
                self.listed.clear();
            }
            let either = rest.starts_with("||") || rest.starts_with(";;");
            self.certain = matches!(character, '\n' | ';') && !either;
            self.sure = character != '|' && !either;
            self.copy(if either || piped { 2 } else { 1 });
            // `a & B=1` and `a | B=1`: the first sets the name, the second
            // sets it in a shell of its own.
            if character == '&' {
                self.certain = true;
            }
        }
        self.starts = true;
        if character == '\n' {
            self.bodies()?;
        }
        Some(())
    }

    /// The word a command starts with: a setting, a word that opens or closes
    /// a compound command, or the program.
    fn first_word(&mut self) -> Option<()> {
        static SETTING: OnceLock<Regex> = OnceLock::new();
        let setting = SETTING.get_or_init(|| {
            Regex::new(
                r#"^(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)=("[\w/.,@+:~${}-]*"|[\w/.,@+:~${}-]*)[ \t]*(?:$|\n|;|&&)"#,
            )
            .expect("static regex")
        });
        let rest = self.rest();
        if self.depth == 0 && self.sure {
            if let Some(found) = setting.captures(rest) {
                let (name, value) = (found.get(1)?, found.get(2)?);
                if ordinary_shell_variable(name.as_str())
                    && self.values.len() < MAX_NAMES
                    && only_read(self.text, name.as_str())
                {
                    if let Some(value) = self.literal(value.as_str()) {
                        self.values.insert(name.as_str(), (value, !self.certain));
                        self.listed.push(name.as_str());
                    }
                } else {
                    // `readonly A; A=1 && B=2`: the first setting fails.
                    self.certain = false;
                }
                self.copy(name.end());
                self.starts = false;
                return Some(());
            }
        }
        let word = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .map_or(rest, |end| &rest[..end]);
        // `if-check` is a program of its own.
        let whole = !rest[word.len()..]
            .starts_with(|c: char| !(c.is_whitespace() || ";&|()<>".contains(c)));
        if whole && OPENERS.contains(&word) {
            self.depth += 1;
        } else if whole && CLOSERS.contains(&word) {
            self.depth = self.depth.checked_sub(1)?;
        }
        self.certain = false;
        self.starts = whole
            && matches!(
                word,
                "do" | "then" | "else" | "elif" | "while" | "until" | "if"
            );
        self.copy(word.len().max(rest.chars().next()?.len_utf8()));
        Some(())
    }

    /// The text a setting gives its name, with the names it reads filled in.
    fn literal(&self, written: &str) -> Option<String> {
        let quoted = written.starts_with('"');
        let mut left = written.trim_matches('"');
        let mut value = String::new();
        if let Some(below) = left.strip_prefix("~/").filter(|_| !quoted) {
            let home = self.home?;
            if !home.starts_with('/') || !home.chars().all(plain) {
                return None;
            }
            value.push_str(home.trim_end_matches('/'));
            value.push('/');
            left = below;
        }
        while let Some(character) = left.chars().next() {
            if character == '$' {
                let (name, length) = reference(left)?;
                value.push_str(&self.values.get(name)?.0);
                left = &left[length..];
            } else {
                value.push(Some(character).filter(|c| plain(*c))?);
                left = &left[character.len_utf8()..];
            }
        }
        let kept = !value.is_empty()
            && value.len() <= MAX_VALUE_BYTES
            && ![OPENERS, CLOSERS, WORDS]
                .iter()
                .any(|words| words.contains(&value.as_str()));
        kept.then_some(value)
    }

    /// `$name` or `${name}` of a followed name is written out; any other
    /// expansion is copied, and a nested command is read like the rest.
    fn dollar(&mut self, double: bool) -> Option<()> {
        let rest = self.rest();
        if rest.starts_with("$(") || rest.starts_with("${") && reference(rest).is_none() {
            // Quoting starts over inside, which this reader does not follow
            // from within quotes.
            if double && !rest.starts_with("${") {
                return None;
            }
            if rest.starts_with("$(") {
                self.depth += 1;
                self.starts = true;
                self.copy(2);
            } else {
                let close = rest.find('}')?;
                let inside = &rest[2..close];
                // `${!N:=b}` and `${(P)N::=b}` set the name that `N` holds.
                if inside.contains(['$', '\'', '"', '\\', '{'])
                    || (inside.starts_with(['!', '(']) && inside.contains('='))
                {
                    return None;
                }
                self.copy(close + 1);
            }
            return Some(());
        }
        if rest.starts_with("$'") || rest.starts_with("$\"") {
            return None;
        }
        if rest.starts_with("$$") {
            self.copy(2);
            return Some(());
        }
        let Some((name, length)) = reference(rest) else {
            self.copy(1);
            return Some(());
        };
        match self.values.get(name) {
            Some((value, _)) => {
                let after = &rest[length..];
                if self.out.len() + value.len() > MAX_WRITTEN_BYTES
                    || !(double || reads_as_written(self.text, &self.out, value, after))
                {
                    return None;
                }
                self.out.push_str(value);
                self.at += length;
                self.changed = true;
            }
            None => self.copy(length),
        }
        Some(())
    }

    fn heredoc(&mut self) -> Option<()> {
        static OPENING: OnceLock<Regex> = OnceLock::new();
        let opening = OPENING.get_or_init(|| {
            Regex::new(r#"^<<(-?)[ \t]*(?:'([\w.-]+)'|"([\w.-]+)"|([\w.-]+))"#)
                .expect("static regex")
        });
        let found = opening.captures(self.rest())?;
        let delimiter = found.get(2).or(found.get(3)).or(found.get(4))?;
        self.heredocs.push(Heredoc {
            delimiter: delimiter.as_str().to_owned(),
            tabs: !found[1].is_empty(),
            literal: found.get(4).is_none(),
        });
        self.copy(found.get(0)?.end());
        // `<<E'O'F` goes on, so the delimiter is not the word read here. A
        // carriage return goes on as well: to the shell it is a letter.
        self.rest()
            .chars()
            .next()
            .is_some_and(|c| " \t\n;&|()<>".contains(c))
            .then_some(())
    }

    /// Copies the bodies of the heredocs the line behind opened. A name in
    /// one stays as it is written.
    fn bodies(&mut self) -> Option<()> {
        for heredoc in std::mem::take(&mut self.heredocs) {
            loop {
                let rest = self.rest();
                if rest.is_empty() {
                    return None;
                }
                let end = rest.find('\n').map_or(rest.len(), |found| found + 1);
                let line = rest[..end].trim_end_matches('\n');
                // The next line belongs to this one, the delimiter included.
                let slashes = line.len() - line.trim_end_matches('\\').len();
                if !heredoc.literal && slashes % 2 == 1 {
                    return None;
                }
                let line = if heredoc.tabs {
                    line.trim_start_matches('\t')
                } else {
                    line
                };
                let last = line == heredoc.delimiter;
                self.copy(end);
                if last {
                    break;
                }
            }
        }
        Some(())
    }
}

/// The name `$name` or `${name}` at the start of `text` reads, and its length.
fn reference(text: &str) -> Option<(&str, usize)> {
    let rest = text.strip_prefix('$')?;
    let (braced, rest) = match rest.strip_prefix('{') {
        Some(rest) => (true, rest),
        None => (false, rest),
    };
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    let name = &rest[..end];
    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    if braced {
        rest[end..].starts_with('}').then_some((name, end + 3))
    } else {
        Some((name, end + 1))
    }
}

#[cfg(test)]
#[path = "chain_literals_plain_names_tests.rs"]
mod tests;
