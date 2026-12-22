//! Commands whose program is a variable the same text binds.
//!
//! Scripts often keep a whole remote login in a variable and run it by name:
//! `R="ssh -i key.pem web-1"` followed by `$R uptime`, or the array form
//! `R=(ssh web-1)` with `"${R[@]}" uptime`. The program word is an expansion,
//! so no rule matched it. Where the text itself binds the name to plain
//! words, they are written in its place, and the rules read that spelling as
//! extra evidence. It never replaces the text the decision is made on.

use std::collections::HashMap;

use super::nested::LEADING_WORDS;

/// `text` with each variable that stands where a program does replaced by the
/// words bound to it earlier, or `None` when there is none.
pub(super) fn with_bound_programs(text: &str) -> Option<String> {
    if !text.contains('$') || !text.contains('=') {
        return None;
    }
    let mut bound: HashMap<String, String> = HashMap::new();
    let mut out = String::with_capacity(text.len());
    let mut replaced = false;
    let mut open = Open::new(text);
    let mut at = 0;
    while at < text.len() {
        let rest = &text[at..];
        // Only a name, a `$` or the quote before one can start either form,
        // so a long run of spaces is not looked back over at every step.
        let opens =
            rest.starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '_' | '$' | '"'));
        if opens && open.at_a_command(&text[..at]) {
            if let Some((name, value, length)) = binding(rest) {
                match value {
                    Some(value) => bound.insert(name.to_owned(), value.to_owned()),
                    None => bound.remove(name),
                };
                out.push_str(&rest[..length]);
                at += length;
                continue;
            }
            if let Some((value, length)) = expansion(rest)
                .and_then(|(name, length)| bound.get(name).map(|value| (value, length)))
            {
                // A repeated long value is not written out without end.
                if out.len() + value.len() > crate::command_model::MAX_COMMAND_BYTES {
                    return None;
                }
                out.push_str(value);
                replaced = true;
                at += length;
                continue;
            }
        }
        let length = open.step(rest, &text[..at]);
        out.push_str(&rest[..length]);
        at += length;
    }
    replaced.then_some(out)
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
}

/// Everything open at one point of a text, innermost last.
struct Open {
    stack: Vec<Opened>,
    /// A text with a heredoc is read throughout, since an apostrophe in its
    /// body opens no string.
    heredoc: bool,
}

impl Open {
    fn new(text: &str) -> Self {
        Self {
            stack: Vec::new(),
            heredoc: text.contains("<<"),
        }
    }

    fn reads_code(&self) -> bool {
        self.stack.last() != Some(&Opened::Data)
    }

    /// Whether a program is named right after `before`, which the first word
    /// of a string run as a script does too.
    fn at_a_command(&self, before: &str) -> bool {
        match self.stack.last() {
            Some(Opened::Data) => false,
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
            '"' | '\'' if self.reads_code() && !self.heredoc => {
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
            _ => {}
        }
        one
    }

    /// The length of the comment that starts `rest`. It ends with the line,
    /// or with the string or backtick it is written in.
    fn comment(&self, rest: &str) -> usize {
        rest.find(|c: char| {
            c == '\n'
                || self.stack.iter().any(|opened| match opened {
                    Opened::Script(quote) => c == *quote,
                    Opened::Backtick => c == '`',
                    Opened::Data => c == '"',
                    Opened::Parenthesis => false,
                })
        })
        .unwrap_or(rest.len())
    }
}

/// Whether a string written after `before` is run as a script: by `eval`,
/// `trap`, or an option such as the `-c` of a shell.
fn runs_its_text(before: &str) -> bool {
    let word = before.split_whitespace().next_back().unwrap_or_default();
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
    let (name, _) = text.split_once('=')?;
    if !is_name(name) {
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

/// A `$NAME`, `${NAME}` or `"${NAME[@]}"` that starts `text` and is a word of
/// its own: the name and the length it takes.
fn expansion(text: &str) -> Option<(&str, usize)> {
    let (name, length) = if let Some(inside) = text.strip_prefix("\"${") {
        let name = &inside[..inside.find("[@]}\"")?];
        (name, 3 + name.len() + 5)
    } else if let Some(inside) = text.strip_prefix("${") {
        let name = &inside[..inside.find('}')?];
        (name, name.len() + 3)
    } else {
        let inside = text.strip_prefix('$')?;
        let end = inside
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(inside.len());
        (&inside[..end], end + 1)
    };
    let alone = text[length..]
        .chars()
        .next()
        .is_none_or(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|' | ')'));
    (is_name(name) && alone).then_some((name, length))
}

fn is_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}
