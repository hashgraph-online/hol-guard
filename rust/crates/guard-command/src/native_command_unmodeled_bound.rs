//! Commands whose program is a variable the same text binds.
//!
//! Scripts often keep a whole remote login in a variable and run it by name:
//! `R="ssh -i key.pem web-1"` followed by `$R uptime`, or the array form
//! `R=(ssh web-1)` with `"${R[@]}" uptime`. The program word is an expansion,
//! so no rule matched it. Where the text itself binds the name to plain
//! words, they are written in its place, and the rules read that spelling as
//! extra evidence. It never replaces the text the decision is made on.

use std::collections::{HashMap, HashSet};

use super::nested::LEADING_WORDS;

/// Builtins that bind the names written after them.
const DECLARATIONS: &[&str] = &["export", "declare", "typeset", "local", "readonly"];

/// The most values of one name that are read. Each needs a reading of the
/// whole text.
const MAX_VALUES: usize = 8;

/// `text` with each variable that stands where a program does replaced by the
/// words bound to it earlier. There is one text for each value a name may
/// have, newest first, and none when no program is a bound variable.
pub(super) fn with_bound_programs(text: &str) -> Vec<String> {
    let mut texts = Vec::new();
    if text.contains('$') && text.contains('=') {
        let mut most = 1;
        while texts.len() < most {
            let (written, values) = with_values(text, texts.len());
            most = values.min(MAX_VALUES);
            texts.extend(written.filter(|_| most > 0));
        }
    }
    texts
}

/// `text` with the value `nth` from the newest written out for each name, or
/// its oldest when it has fewer, and the most values any of them had.
fn with_values(text: &str, nth: usize) -> (Option<String>, usize) {
    // An assignment behind `&&`, in a branch or in a subshell may not count
    // for the commands after it, so an earlier value is kept beside it.
    let mut bound: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut out = String::with_capacity(text.len());
    let mut most = 0;
    let mut open = Open::default();
    let mut declares = false;
    let mut assigned = None;
    let mut at = 0;
    while at < text.len() {
        open.leave_bodies(at);
        let rest = &text[at..];
        // Only a name, a `$` or the quote before one can start either form,
        // so a long run of spaces is not looked back over at every step.
        let opens =
            rest.starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '_' | '$' | '"'));
        if opens {
            // A program may follow the assignments made only for it.
            let runs = open.at_a_command(&text[..at])
                || assigned == Some(text[..at].trim_end_matches([' ', '\t']).len());
            declares |= runs && DECLARATIONS.contains(&leading_name(rest));
            let word = text[..at].ends_with([' ', '\t']);
            if let Some((name, value, length)) =
                binding(rest).filter(|_| runs || (declares && word && open.reads_code()))
            {
                if let Some(value) = value {
                    let values = bound.entry(name).or_default();
                    values.retain(|earlier| *earlier != value);
                    values.push(value);
                }
                out.push_str(&rest[..length]);
                at += length;
                assigned = runs.then_some(at);
                continue;
            }
            let value = expansion(rest).filter(|_| runs).and_then(|expansion| {
                let values = bound.get(expansion.name)?;
                let value = values[values.len().saturating_sub(nth + 1)];
                // A quoted scalar is one word, however many its value holds.
                let one_word = !expansion.scalar_in_quotes || !value.contains([' ', '\t']);
                one_word.then_some((value, expansion.length, values.len()))
            });
            // A repeated long value is not written out without end.
            if let Some((value, length, values)) = value.filter(|(value, ..)| {
                out.len() + value.len() <= crate::command_model::MAX_COMMAND_BYTES
            }) {
                out.push_str(value);
                most = most.max(values);
                at += length;
                continue;
            }
        }
        let length = open.step(rest, &text[..at]);
        declares &= !matches!(&rest[..length], ";" | "&" | "|" | "\n");
        out.push_str(&rest[..length]);
        at += length;
    }
    ((most > 0).then_some(out), most)
}

/// What is open at one point of a text.
#[derive(Clone, Copy, PartialEq)]
enum Opened {
    /// A double-quoted string of data, where only a substitution runs.
    Data,
    /// A string the word before it runs as a script, with its quote.
    Script(char),
    /// `$(`, or a parenthesis inside one.
    Parenthesis,
    Backtick,
    /// A heredoc body that ends at this offset, where only a substitution
    /// runs.
    Body(usize),
}

/// Everything open at one point of a text, innermost last.
#[derive(Default)]
struct Open {
    stack: Vec<Opened>,
    /// The heredocs whose bodies start on the next line.
    heredocs: Vec<Heredoc>,
    /// The first offset at which a body on the stack ends.
    next_end: Option<usize>,
    /// Heredocs with no delimiter line in the rest of the text, so it is not
    /// searched for each of them again.
    unended: HashSet<Heredoc>,
}

/// The delimiter of a heredoc, and how the shell reads its body.
#[derive(PartialEq, Eq, Hash)]
struct Heredoc {
    delimiter: String,
    quoted: bool,
    strips_tabs: bool,
}

impl Open {
    /// Closes every heredoc body that ends at or before `at`, with whatever
    /// its text left open.
    fn leave_bodies(&mut self, at: usize) {
        if self.next_end.is_none_or(|end| end > at) {
            return;
        }
        if let Some(ended) = self
            .stack
            .iter()
            .position(|opened| matches!(opened, Opened::Body(end) if *end <= at))
        {
            self.stack.truncate(ended);
        }
        self.next_end = self
            .stack
            .iter()
            .filter_map(|opened| match opened {
                Opened::Body(end) => Some(*end),
                _ => None,
            })
            .min();
    }

    fn reads_code(&self) -> bool {
        !matches!(self.stack.last(), Some(Opened::Data | Opened::Body(_)))
    }

    /// Whether a program is named right after `before`, which the first word
    /// of a string run as a script does too.
    fn at_a_command(&self, before: &str) -> bool {
        match self.stack.last() {
            Some(Opened::Data | Opened::Body(_)) => false,
            Some(Opened::Script(quote)) if before.ends_with(*quote) => true,
            _ => starts_a_command(before),
        }
    }

    /// Reads what starts `rest`, and returns the length that holds no
    /// variable to look at: one character, or a whole comment or string.
    fn step(&mut self, rest: &str, before: &str) -> usize {
        let Some(next) = rest.chars().next() else {
            return 0;
        };
        let one = next.len_utf8();
        if next == '\\' {
            return one + rest[one..].chars().next().map_or(0, char::len_utf8);
        }
        if next == '#' && self.reads_code() && starts_a_word(before) {
            return self.comment(rest);
        }
        let top = self.stack.last().copied();
        match next {
            '"' if top == Some(Opened::Data) => {
                self.stack.pop();
            }
            '"' | '\'' if top == Some(Opened::Script(next)) => {
                self.stack.pop();
            }
            '"' | '\'' if self.reads_code() => {
                if runs_its_text(before) {
                    self.stack.push(Opened::Script(next));
                } else if let Some(close) = closing_quote(&rest[1..], next) {
                    let inside = &rest[1..=close];
                    if next == '\'' || !substitutes(inside) {
                        return close + 2;
                    }
                    self.stack.push(Opened::Data);
                }
            }
            '`' if top == Some(Opened::Backtick) => {
                self.stack.pop();
            }
            '`' => self.stack.push(Opened::Backtick),
            '$' if rest[1..].starts_with('(') => {
                self.stack.push(Opened::Parenthesis);
                return 2;
            }
            '(' if top == Some(Opened::Parenthesis) => self.stack.push(Opened::Parenthesis),
            ')' if top == Some(Opened::Parenthesis) => {
                self.stack.pop();
            }
            '<' if self.reads_code() && rest.starts_with("<<") => {
                if rest.starts_with("<<<") {
                    return 3;
                }
                let (heredoc, length) = Heredoc::read(rest);
                self.heredocs.push(heredoc);
                return length;
            }
            '\n' if !self.heredocs.is_empty() => {
                return one + self.bodies(&rest[one..], before);
            }
            _ => {}
        }
        one
    }

    /// The length to step over for the heredoc bodies that start `text`,
    /// after the line that ends `before`. A body handed to a shell is a
    /// script, so it is read like the text around it.
    fn bodies(&mut self, text: &str, before: &str) -> usize {
        let line = before.rsplit('\n').next().unwrap_or(before);
        let feeds_a_shell = line
            .split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | '<'))
            .filter_map(|word| word.rsplit('/').next())
            .any(|word| matches!(word, "sh" | "bash" | "dash" | "ksh" | "zsh"));
        let heredocs = std::mem::take(&mut self.heredocs);
        let mut end = 0;
        let mut substituted = false;
        for heredoc in heredocs {
            if self.unended.contains(&heredoc) {
                continue;
            }
            // Without its delimiter this is no heredoc the text shows, such
            // as the shift in `$((1 << 2))`.
            if let Some(length) = heredoc.end(&text[end..]) {
                substituted |= !heredoc.quoted && substitutes(&text[end..end + length]);
                end += length;
            } else {
                self.unended.insert(heredoc);
            }
        }
        if end == 0 || feeds_a_shell {
            return 0;
        }
        if !substituted {
            return end;
        }
        let end = before.len() + 1 + end;
        self.stack.push(Opened::Body(end));
        self.next_end = Some(self.next_end.map_or(end, |next| next.min(end)));
        0
    }

    /// The length of the comment that starts `rest`. It ends with the line,
    /// or with the script or backtick it is written in.
    fn comment(&self, rest: &str) -> usize {
        // A comment in a substitution may hold the quote of the string around
        // it, so only these end it early.
        let closes = |quote: char| {
            self.stack.iter().any(|opened| match opened {
                Opened::Script(open) => *open == quote,
                Opened::Backtick => quote == '`',
                Opened::Data | Opened::Parenthesis | Opened::Body(_) => false,
            })
        };
        let ends = ['"', '\'', '`'].map(|quote| (quote, closes(quote)));
        rest.find(|c: char| c == '\n' || ends.contains(&(c, true)))
            .unwrap_or(rest.len())
    }
}

impl Heredoc {
    /// The heredoc whose `<<` starts `text`, and the length of its operator
    /// and delimiter.
    fn read(text: &str) -> (Self, usize) {
        let strips_tabs = text.starts_with("<<-");
        let operator = if strips_tabs { 3 } else { 2 };
        let after = &text[operator..];
        let word = after.trim_start_matches([' ', '\t']);
        let mut quote = None;
        let length = word
            .find(|c: char| {
                match quote {
                    Some(open) if c == open => quote = None,
                    Some(_) => return c == '\n',
                    None if matches!(c, '"' | '\'') => quote = Some(c),
                    None => {
                        return c.is_whitespace()
                            || matches!(c, ';' | '&' | '|' | '<' | '>' | '(' | ')')
                    }
                }
                false
            })
            .unwrap_or(word.len());
        let written = &word[..length];
        let delimiter = written.replace(['"', '\'', '\\'], "");
        let heredoc = Self {
            quoted: delimiter.len() < written.len(),
            delimiter,
            strips_tabs,
        };
        (heredoc, operator + after.len() - word.len() + length)
    }

    /// Where the body that starts `text` ends, past the delimiter's line.
    fn end(&self, text: &str) -> Option<usize> {
        let mut end = 0;
        text.split_inclusive('\n').find_map(|line| {
            end += line.len();
            let mut written = line.strip_suffix('\n').unwrap_or(line);
            if self.strips_tabs {
                written = written.trim_start_matches('\t');
            }
            (written == self.delimiter).then_some(end)
        })
    }
}

/// Whether a string written after `before` is run as a script: by `eval`,
/// `trap`, or an option such as the `-c` of a shell.
fn runs_its_text(before: &str) -> bool {
    // Every word that counts is short, so a long one is not read back over
    // for each quote it holds.
    let start = before
        .trim_end()
        .char_indices()
        .rev()
        .take(16)
        .find(|(_, c)| c.is_whitespace())
        .map(|(at, c)| at + c.len_utf8());
    let word = match start {
        Some(start) => before[start..].trim_end(),
        None if before.len() <= 16 => before.trim_end(),
        None => return false,
    };
    matches!(word, "eval" | "trap" | "--")
        || (word.starts_with('-') && !word.starts_with("--") && word.ends_with('c'))
}

/// Whether the shell runs a command inside `text` to expand it.
fn substitutes(text: &str) -> bool {
    text.contains("$(") || text.contains('`')
}

fn starts_a_word(before: &str) -> bool {
    before
        .chars()
        .next_back()
        .is_none_or(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '('))
}

/// Where the string opened by `quote` just before `text` closes.
pub(super) fn closing_quote(text: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    text.char_indices().find_map(|(at, c)| {
        if escaped {
            escaped = false;
        } else if c == '\\' && quote == '"' {
            escaped = true;
        } else if c == quote {
            return Some(at);
        }
        None
    })
}

/// Whether a word written right after `before` is where a program is named.
fn starts_a_command(before: &str) -> bool {
    let line = before.trim_end_matches([' ', '\t']);
    if line.is_empty() || line.ends_with(['\n', ';', '&', '|', '(', '`']) {
        return !line.ends_with("\\\n");
    }
    line.len() < before.len()
        && LEADING_WORDS.contains(
            &line
                .rsplit(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '('))
                .next()
                .unwrap_or(line),
        )
}

/// A `NAME=value` that starts `text`: its name, the words it binds when they
/// are plain, and the length it takes.
fn binding(text: &str) -> Option<(&str, Option<&str>, usize)> {
    let name = leading_name(text);
    if !is_name(name) || !text[name.len()..].starts_with('=') {
        return None;
    }
    let start = name.len() + 1;
    let value = &text[start..];
    // The shell does not read quotes a plain value holds as quotes again, so
    // only an array's words may carry them.
    let array = value.starts_with('(');
    let (inner, length) = match value.chars().next() {
        Some(quote @ ('"' | '\'')) => {
            let close = value[1..].find(quote)? + 1;
            (&value[1..close], close + 1)
        }
        Some('(') => {
            let close = value.find(')')?;
            (&value[1..close], close + 1)
        }
        _ => {
            let end = value
                .find(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|'))
                .unwrap_or(value.len());
            (&value[..end], end)
        }
    };
    // More text joined to the value makes it something else, and an operator
    // inside it is a plain character to the shell, not one that splits.
    let ends = value[length..]
        .chars()
        .next()
        .is_none_or(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|' | ')'));
    if substitutes(inner) {
        // The command inside may run a variable too, so only the name is
        // stepped over.
        return Some((name, None, start));
    }
    let plain = ends
        && !inner.trim().is_empty()
        && (array || !inner.contains(['"', '\'']))
        && !inner.contains([';', '&', '|', '<', '>', '(', ')', '`', '\\', '\n', '#']);
    Some((name, plain.then_some(inner), start + length))
}

/// A variable that stands as a word of its own.
struct Expansion<'a> {
    name: &'a str,
    length: usize,
    /// Written `"$NAME"` or `"${NAME}"`, so its value is one word.
    scalar_in_quotes: bool,
}

/// The `$NAME`, `${NAME}`, `"$NAME"`, `"${NAME}"` or `"${NAME[@]}"` that
/// starts `text`.
fn expansion(text: &str) -> Option<Expansion<'_>> {
    let quoted = text.starts_with('"');
    let inside = text[usize::from(quoted)..].strip_prefix('$')?;
    let braced = inside.strip_prefix('{');
    let name = leading_name(braced.unwrap_or(inside));
    let after = &braced.unwrap_or(inside)[name.len()..];
    let array = braced.is_some() && quoted && after.starts_with("[@]");
    let close = match (braced.is_some(), quoted) {
        (true, true) if array => "[@]}\"",
        (true, true) => "}\"",
        (true, false) => "}",
        (false, true) => "\"",
        (false, false) => "",
    };
    let rest = after.strip_prefix(close)?;
    let alone = rest
        .chars()
        .next()
        .is_none_or(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|' | ')'));
    (is_name(name) && alone).then_some(Expansion {
        name,
        length: text.len() - rest.len(),
        scalar_in_quotes: quoted && !array,
    })
}

/// The letters, digits and underscores `text` starts with.
fn leading_name(text: &str) -> &str {
    let end = text
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(text.len());
    &text[..end]
}

fn is_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}
