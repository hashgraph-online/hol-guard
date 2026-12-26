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
pub(super) fn number_loop_body(
    chars: &[char],
    arithmetic: &[(usize, usize)],
    start: usize,
    end: usize,
) -> Option<usize> {
    let mut before = start;
    while before > 0 && matches!(chars[before - 1], ' ' | '\t') {
        before -= 1;
    }
    let keyword = before.checked_sub(3)?;
    if before == start
        || chars[keyword..before] != ['f', 'o', 'r']
        || !in_command_position(chars, keyword)
        || !read_as_command(chars, keyword)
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
    body_end(chars, arithmetic, list_end)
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
/// and keeps the refusal. A comment, a here-document, an array or a `case` can
/// hold a loose keyword, so a body with one of them is not read, and neither is
/// one whose quotes [`Quotes`] is unsure of. Arithmetic opens no loop.
fn body_end(chars: &[char], arithmetic: &[(usize, usize)], from: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut quotes = Quotes::default();
    for at in from..chars.len() {
        let quoted = quotes.step(chars, at);
        if quotes.unsure {
            return None;
        }
        if quoted {
            continue;
        }
        if holds_loose_words(chars, at) {
            return None;
        }
        if !word_starts(chars, at) {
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
            "case" => return None,
            // `for_=0` and `for=0` are assignments, and `$((1 | for ))`
            // reads a name.
            "for" | "while" | "until" | "select"
                if matches!(chars.get(at + word.len()), Some(' ' | '\t' | '\n'))
                    && !arithmetic
                        .iter()
                        .any(|&(open, close)| (open..=close).contains(&at))
                    && in_command_position(chars, at) =>
            {
                // `[[ a || for ]]` compares the word.
                if in_test(chars, at) {
                    return None;
                }
                depth += 1;
            }
            _ => {}
        }
    }
    None
}

/// Whether what starts at the unquoted `at` holds words that are not commands:
/// a comment, a here-document, an array or a `+(a|b)` pattern.
fn holds_loose_words(chars: &[char], at: usize) -> bool {
    let next = chars.get(at + 1);
    match chars[at] {
        '#' => word_starts(chars, at),
        '<' => next == Some(&'<'),
        '=' | '?' | '*' | '+' | '@' | '!' => next == Some(&'('),
        _ => false,
    }
}

/// Whether the text before `at` leaves it outside every quote, comment,
/// here-document and array, so a keyword there is one the shell reads.
fn read_as_command(chars: &[char], at: usize) -> bool {
    let mut quotes = Quotes::default();
    for index in 0..at {
        let quoted = quotes.step(chars, index);
        if quotes.unsure || (!quoted && holds_loose_words(chars, index)) {
            return false;
        }
    }
    !quotes.open()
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

fn in_test(chars: &[char], at: usize) -> bool {
    let from = chars[..at]
        .iter()
        .rposition(|character| matches!(character, ';' | '\n'))
        .map_or(0, |index| index + 1);
    chars[from..at].windows(2).any(|pair| pair == ['[', '['])
}

/// Whether a command starts at `at`: after an operator, a line break or a
/// keyword that opens a body and itself stands where a command starts, so the
/// words of `echo then for` open nothing.
fn in_command_position(chars: &[char], at: usize) -> bool {
    let mut at = at;
    loop {
        let mut before = at;
        while before > 0 && matches!(chars[before - 1], ' ' | '\t') {
            before -= 1;
        }
        let Some(last) = before.checked_sub(1) else {
            return true;
        };
        if matches!(chars[last], ';' | '\n' | '&' | '|' | '(') {
            // An escaped operator is text, and `>&` or `>|` names a file.
            return last
                .checked_sub(1)
                .is_none_or(|index| !matches!(chars[index], '\\' | '<' | '>' | '='));
        }
        let from = chars[..before]
            .iter()
            .rposition(|character| {
                character.is_whitespace() || matches!(character, ';' | '&' | '|' | '(')
            })
            .map_or(0, |index| index + 1);
        let word: String = chars[from..before].iter().collect();
        if before == at || !matches!(word.as_str(), "do" | "then" | "else" | "{" | "!") {
            return false;
        }
        at = from;
    }
}

/// Whether the text may write a variable whose name it does not spell, as
/// `printf -v "$name"`, `read "$name"` or `${!name:=…}` do. With `strict`, a
/// command that runs text or a file this one does not show, or that an
/// expansion names, counts too. `arithmetic` holds the arithmetic spans, which
/// store only numbers.
pub(super) fn may_write_unnamed(
    chars: &[char],
    arithmetic: &[(usize, usize)],
    strict: bool,
) -> bool {
    let mut text = String::new();
    for (at, &character) in chars.iter().enumerate() {
        if arithmetic
            .iter()
            .any(|&(open, close)| (open..=close).contains(&at))
        {
            continue;
        }
        // A redirection ends a word with no blank beside it.
        if matches!(character, '<' | '>') {
            text.extend([' ', character, ' ']);
        } else {
            text.push(character);
        }
    }
    text.contains("${!")
        || text
            .split([';', '\n', '&', '|', '(', ')', '`'])
            .any(|statement| statement_writes_unnamed(statement, strict))
}

fn statement_writes_unnamed(raw: &str, strict: bool) -> bool {
    let statement = raw.replace(['\'', '"', '\\'], "");
    let words: Vec<&str> = statement.split_whitespace().collect();
    let mut lead = words.iter().skip_while(|word| {
        matches!(
            **word,
            "do" | "then" | "else" | "elif" | "if" | "while" | "until" | "{" | "!" | "time"
        )
    });
    // `echo read` only prints the word. A quote could have opened earlier, so
    // that the `echo` is itself inside a value.
    if lead.clone().next() == Some(&"echo") && !raw.contains(['\'', '"', '\\']) {
        return false;
    }
    let command = lead.find(|word| {
        !matches!(**word, "command" | "builtin")
            && !word.starts_with('-')
            && (word.starts_with('$') || !word.contains('='))
    });
    let computed = |word: &str| word.contains(['$', '*', '?', '[', '{']);
    // A command named by an expansion, or one a redirection hides, could be
    // any of the writers below.
    let unread = command.is_some_and(|word| {
        matches!(*word, "." | "<" | ">")
            || word.chars().all(|character| character.is_ascii_digit())
            || (computed(word) && !matches!(*word, "[" | "[["))
    });
    if unread && (strict || words.iter().any(|word| word.starts_with("-v"))) {
        return true;
    }
    words.iter().enumerate().any(|(at, word)| {
        let rest = &words[at + 1..];
        match *word {
            "printf" => {
                rest.iter().any(|word| word.starts_with("-v"))
                    || rest.first().is_some_and(|word| {
                        word.starts_with(['$', '*', '?', '{', '<', '>'])
                            || word.starts_with("[-")
                            || (word.starts_with('-') && !word.starts_with("--"))
                    })
            }
            "eval" | "source" | "alias" | "enable" | "trap" => strict,
            "read" | "mapfile" | "readarray" | "declare" | "typeset" | "local" | "export"
            | "readonly" | "getopts" | "let" | "wait" => {
                strict
                    || rest.iter().enumerate().any(|(index, word)| {
                        // `< "$file"` names a file, and `A=$x` spells its name.
                        let file = index > 0 && matches!(rest[index - 1], "<" | ">");
                        !file && word.split('=').next().is_some_and(computed)
                    })
            }
            _ => false,
        }
    })
}

/// What a quoted stretch is inside of.
#[derive(Clone, Copy)]
enum Frame {
    /// `"…"`.
    Double,
    /// `$(…)` inside double quotes, or a `(…)` inside that.
    Substitution,
    /// `${…}`.
    Parameter,
}

/// Which characters are quoted. A `$(…)` inside double quotes has quotes of its
/// own, so `"$(a "b")"` is one word. `unsure` is set at a form whose end this
/// does not read, and stays set.
#[derive(Default)]
struct Quotes {
    frames: Vec<Frame>,
    single: bool,
    escaped: bool,
    /// The character before was a `$` that opens an expansion.
    dollar: bool,
    unsure: bool,
}

impl Quotes {
    fn open(&self) -> bool {
        self.single || self.escaped || !self.frames.is_empty()
    }

    /// Reads the character at `at` and says whether it was quoted, part of a
    /// `${…}` or a quote itself.
    fn step(&mut self, chars: &[char], at: usize) -> bool {
        let dollar = std::mem::take(&mut self.dollar);
        let was_open = self.open();
        let character = chars[at];
        let inside = matches!(self.frames.last(), Some(Frame::Substitution));
        if self.escaped {
            self.escaped = false;
            // Bash joins the lines first, so `ca\` and `se` make one word.
            self.unsure |= inside
                && character == '\n'
                && at >= 2
                && !ends_word(chars.get(at - 2))
                && !ends_word(chars.get(at + 1));
            return true;
        }
        if self.single {
            self.single = character != '\'';
            return true;
        }
        let frame = self.frames.last().copied();
        match (character, frame) {
            ('\\', _) => self.escaped = true,
            ('$', _) => self.dollar = !dollar,
            ('{', _) if dollar => self.frames.push(Frame::Parameter),
            ('(', Some(_)) if dollar => self.frames.push(Frame::Substitution),
            ('(', Some(Frame::Substitution)) => self.frames.push(Frame::Substitution),
            (')', Some(Frame::Substitution))
            | ('}', Some(Frame::Parameter))
            | ('"', Some(Frame::Double)) => {
                self.frames.pop();
            }
            // Backquotes unescape their text first, `$[…]` has quotes of its
            // own, and a `${…}` reads quotes by where it stands.
            ('`', _) | ('\'' | '"', Some(Frame::Parameter)) => self.unsure = true,
            ('[', Some(_)) if dollar => self.unsure = true,
            ('"', _) => self.frames.push(Frame::Double),
            // `$'…'` holds escaped quotes.
            ('\'', None | Some(Frame::Substitution)) if dollar => self.unsure = true,
            ('\'', None | Some(Frame::Substitution)) => self.single = true,
            // A comment, a here-document or a `case` pattern can hold a
            // bracket or a quote that closes nothing.
            ('#', Some(Frame::Substitution)) if ends_word(chars[..at].last()) => {
                self.unsure = true;
            }
            ('<', Some(Frame::Substitution)) if chars.get(at + 1) == Some(&'<') => {
                self.unsure = true;
            }
            ('e', Some(Frame::Substitution)) if case_ends(chars, at) => self.unsure = true,
            _ => {}
        }
        was_open || self.open()
    }
}

/// Whether a word cannot run through this character. The ends of the text count.
fn ends_word(character: Option<&char>) -> bool {
    character.is_none_or(|character| {
        character.is_whitespace()
            || matches!(character, ';' | '&' | '|' | '(' | ')' | '<' | '>' | '`')
    })
}

/// Whether the `e` at `at` ends a word `case`, and not `showcase` or
/// `case-study`. Any other character after it leaves the question open.
fn case_ends(chars: &[char], at: usize) -> bool {
    chars[..at].ends_with(&['c', 'a', 's'])
        && ends_word(chars[..at - 3].last())
        && !chars.get(at + 1).is_some_and(|next| {
            next.is_ascii_alphanumeric() || matches!(next, '-' | '_' | '.' | '/' | ':' | '=')
        })
}
