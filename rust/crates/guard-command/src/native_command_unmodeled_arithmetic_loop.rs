//! The loop variable of `for i in 1 2 3; do …; done` as a number.
//!
//! Inside its body a `for` variable holds one word of the loop's list. When
//! every word of that list is digits, a `{1..5}` range or `$(seq 1 5)`, the
//! body reads a number, whether or not the loop itself runs. After `done` the
//! name may hold whatever it held before, so the binding ends there.

use super::binding::word_starts;

/// The end of the body of the unquoted `for` whose variable starts at
/// `start`, when that loop walks numbers and nothing else. `None` when the
/// name is no such variable or no `done` closes the loop.
pub(super) fn number_loop_body(chars: &[char], start: usize, end: usize) -> Option<usize> {
    let mut before = start;
    while before > 0 && matches!(chars[before - 1], ' ' | '\t') {
        before -= 1;
    }
    let keyword = before.checked_sub(3)?;
    if before == start
        || chars[keyword..before] != ['f', 'o', 'r']
        || !in_command_position(chars, keyword)
        || quoted_at(chars, keyword)
    {
        return None;
    }
    let list: String = chars[end..].iter().collect();
    let list = list.trim_start_matches([' ', '\t']).strip_prefix("in")?;
    let close = list.find([';', '\n'])?;
    let words = &list[..close];
    if !words.starts_with([' ', '\t']) || !walks_numbers(words.trim()) {
        return None;
    }
    let list_end = chars.len() - list[close..].chars().count();
    body_end(chars, list_end)
}

fn walks_numbers(words: &str) -> bool {
    if let Some(range) = words
        .strip_prefix("$(seq ")
        .and_then(|rest| rest.strip_suffix(')'))
    {
        return all_match(range, digits);
    }
    all_match(words, |word| {
        digits(word)
            || word
                .strip_prefix('{')
                .and_then(|rest| rest.strip_suffix('}'))
                .and_then(|range| range.split_once(".."))
                .is_some_and(|(first, last)| digits(first) && digits(last))
    })
}

fn all_match(words: &str, matches: impl Fn(&str) -> bool) -> bool {
    let mut words = words.split([' ', '\t']).filter(|word| !word.is_empty());
    words.next().is_some_and(&matches) && words.all(matches)
}

fn digits(word: &str) -> bool {
    !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_digit())
}

/// Where the `done` that closes the loop starts. A loop keyword opens a loop
/// only where a command starts, and any unquoted word `done` closes one unless
/// [`printed`] says a plain `echo` prints it, so a misread ends the body early
/// and keeps the refusal.
fn body_end(chars: &[char], from: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut quotes = Quotes::default();
    for at in from..chars.len() {
        if quotes.step(chars[at]) || !word_starts(chars, at) {
            continue;
        }
        let word: String = chars[at..]
            .iter()
            .take_while(|character| character.is_ascii_alphanumeric())
            .collect();
        match word.as_str() {
            "done" if !printed(chars, at) => {
                depth -= 1;
                if depth == 0 {
                    return Some(at);
                }
            }
            "for" | "while" | "until" | "select" if in_command_position(chars, at) => depth += 1,
            _ => {}
        }
    }
    None
}

/// Whether the word at `at` is an operand of a plain `echo` or `printf`, as in
/// `echo done`. A quote, an escape or an expansion before it is not read.
fn printed(chars: &[char], at: usize) -> bool {
    let from = chars[..at]
        .iter()
        .rposition(|character| matches!(character, ';' | '\n' | '&' | '|' | '(' | ')'))
        .map_or(0, |index| index + 1);
    let statement: String = chars[from..at].iter().collect();
    if statement.contains(['\'', '"', '\\', '`', '$', '<', '>', '#']) {
        return false;
    }
    statement
        .split_whitespace()
        .find(|word| !matches!(*word, "do" | "then" | "else"))
        .is_some_and(|word| matches!(word, "echo" | "printf"))
}

/// Whether a command starts at `at`: after an operator, a line break or a
/// keyword that opens a body.
fn in_command_position(chars: &[char], at: usize) -> bool {
    let mut before = at;
    while before > 0 && matches!(chars[before - 1], ' ' | '\t') {
        before -= 1;
    }
    if before == 0 || matches!(chars[before - 1], ';' | '\n' | '&' | '|' | '(') {
        return true;
    }
    let from = chars[..before]
        .iter()
        .rposition(|character| character.is_whitespace() || matches!(character, ';' | '&' | '|'))
        .map_or(0, |index| index + 1);
    let word: String = chars[from..before].iter().collect();
    before < at && matches!(word.as_str(), "do" | "then" | "else" | "{" | "!")
}

fn quoted_at(chars: &[char], at: usize) -> bool {
    let mut quotes = Quotes::default();
    for &character in &chars[..at] {
        quotes.step(character);
    }
    quotes.open()
}

#[derive(Default)]
struct Quotes {
    single: bool,
    double: bool,
    escaped: bool,
}

impl Quotes {
    fn open(&self) -> bool {
        self.single || self.double || self.escaped
    }

    /// Reads one character and says whether it was quoted or a quote itself.
    fn step(&mut self, character: char) -> bool {
        if self.escaped {
            self.escaped = false;
            return true;
        }
        match character {
            '\'' if !self.double => self.single = !self.single,
            _ if self.single => {}
            '\\' => self.escaped = true,
            '"' => self.double = !self.double,
            _ => return self.double,
        }
        true
    }
}
