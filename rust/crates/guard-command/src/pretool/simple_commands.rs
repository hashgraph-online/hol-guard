//! Where the simple commands of a shell text sit, and the words of each.
//!
//! Readers that restate one command inside a longer text need to know where
//! it starts, which of its words are redirects and which substitutions a word
//! holds. The scan understands lists, pipelines, groups, quotes, command
//! substitutions and redirects. Anything else, such as a heredoc, a
//! backquote, a comment, a function, an array, a `case` arm, arithmetic or an
//! escape that joins two lines, gives `None`, so a caller never works from a
//! guess.

const MAX_CHARS: usize = 8192;
const MAX_DEPTH: usize = 6;

/// Words that open a shape this scan does not read.
const UNREAD: &[&str] = &["[[", "case", "coproc", "function", "select"];

/// Words that come before the command they run.
const RESERVED: &[&str] = &[
    "if", "then", "elif", "else", "while", "until", "do", "!", "{",
];

/// One word, by byte offset, and the `$( … )` spans written directly in it.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Word {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) substitutions: Vec<(usize, usize)>,
}

/// One simple command. `words` leaves out reserved words before the command
/// and every redirect.
#[derive(Clone, Debug, Default)]
pub(crate) struct Simple {
    pub(crate) words: Vec<Word>,
    /// Its here-strings: where the operator starts, and the word it feeds.
    pub(crate) here_strings: Vec<(usize, Word)>,
    /// Whether it also takes input with `<`, or names a descriptor for one.
    pub(crate) other_input: bool,
    /// Whether an output redirect comes ahead of its program.
    pub(crate) leading_output: bool,
}

/// One redirect that opens a file or copies a descriptor with `<` or `>`.
#[derive(Clone, Debug)]
pub(crate) struct Redirect {
    /// What follows the operator: a file, a descriptor number or `-`.
    pub(crate) target: Word,
    /// Whether it opens the file to read from it.
    pub(crate) input: bool,
    /// Whether `target` follows `<&`, `>&` or `<>`.
    pub(crate) copies: bool,
    /// The program of the command it stands in, when that was written first.
    pub(crate) program: Option<Word>,
}

/// Every simple command in `text`, those inside a substitution before the one
/// that holds it.
pub(crate) fn simple_commands(text: &str) -> Option<Vec<Simple>> {
    commands_and_redirects(text).map(|(commands, _)| commands)
}

/// [`simple_commands`], and every redirect in `text` in the order written.
pub(crate) fn commands_and_redirects(text: &str) -> Option<(Vec<Simple>, Vec<Redirect>)> {
    scan(text).map(|scan| (scan.found, scan.redirects))
}

/// Whether `text` holds a here-string that feeds no program of its own, as
/// `<<< "$(date)"` does. [`simple_commands`] has no command to list it with.
pub(crate) fn feeds_no_program(text: &str) -> bool {
    scan(text).is_some_and(|scan| scan.unfed)
}

fn scan(text: &str) -> Option<Scan<'_>> {
    if text.len() > MAX_CHARS || text.contains("\\\n") {
        return None;
    }
    let mut scan = Scan {
        text,
        at: 0,
        found: Vec::new(),
        redirects: Vec::new(),
        unfed: false,
    };
    scan.list(false, 0)?;
    Some(scan)
}

struct Scan<'a> {
    text: &'a str,
    at: usize,
    found: Vec<Simple>,
    redirects: Vec<Redirect>,
    unfed: bool,
}

impl Scan<'_> {
    fn peek(&self) -> Option<char> {
        self.text[self.at..].chars().next()
    }

    fn starts(&self, prefix: &str) -> bool {
        self.text[self.at..].starts_with(prefix)
    }

    fn blanks(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.at += 1;
        }
    }

    /// A list of pipelines up to the end of the text, or to the `)` that
    /// closes it when `inside`.
    fn list(&mut self, inside: bool, depth: usize) -> Option<()> {
        if depth > MAX_DEPTH {
            return None;
        }
        let mut current = Simple::default();
        let mut grouped = false;
        loop {
            self.blanks();
            let Some(value) = self.peek() else {
                self.finish(&mut current);
                return (!inside).then_some(());
            };
            match value {
                '&' if self.starts("&>") => {
                    self.at += 1;
                    current.leading_output |= current.words.is_empty();
                    self.output(&current, depth)?;
                }
                // Two of these in a row part nothing more than one does.
                '\n' | ';' | '&' | '|' => {
                    self.finish(&mut current);
                    grouped = false;
                    self.at += 1;
                }
                ')' if inside => {
                    self.finish(&mut current);
                    self.at += 1;
                    return Some(());
                }
                '(' if current.words.is_empty() && !grouped && !self.starts("((") => {
                    self.at += 1;
                    self.list(true, depth + 1)?;
                    grouped = true;
                }
                '(' | ')' | '#' => return None,
                '<' => self.input(&mut current, depth)?,
                '>' => {
                    current.leading_output |= current.words.is_empty();
                    self.output(&current, depth)?;
                }
                _ => {
                    let word = self.word(depth)?;
                    let text = &self.text[word.start..word.end];
                    if matches!(self.peek(), Some('<' | '>'))
                        && (text.bytes().all(|byte| byte.is_ascii_digit()) || text.starts_with('{'))
                    {
                        current.other_input |= self.peek() == Some('<');
                    // A word straight after `( … )` starts no command.
                    } else if grouped || current.words.is_empty() && UNREAD.contains(&text) {
                        return None;
                    } else if !current.words.is_empty() || !RESERVED.contains(&text) {
                        current.words.push(word);
                    }
                }
            }
        }
    }

    fn finish(&mut self, current: &mut Simple) {
        let simple = std::mem::take(current);
        if !simple.words.is_empty() {
            self.found.push(simple);
        } else {
            self.unfed |= !simple.here_strings.is_empty();
        }
    }

    fn input(&mut self, current: &mut Simple, depth: usize) -> Option<()> {
        let operator = self.at;
        if self.starts("<<<") {
            self.at += 3;
            self.blanks();
            let word = self.word(depth)?;
            current.here_strings.push((operator, word));
            return Some(());
        }
        if self.starts("<<") || self.starts("<(") {
            return None;
        }
        self.at += 1;
        let copies = matches!(self.peek(), Some('&' | '>'));
        if copies {
            self.at += 1;
        }
        self.blanks();
        let target = self.word(depth)?;
        self.redirects.push(Redirect {
            target,
            input: true,
            copies,
            program: current.words.first().cloned(),
        });
        current.other_input = true;
        Some(())
    }

    fn output(&mut self, current: &Simple, depth: usize) -> Option<()> {
        self.at += 1;
        let copies = self.peek() == Some('&');
        if matches!(self.peek(), Some('>' | '&' | '|')) {
            self.at += 1;
        }
        self.blanks();
        // `>(` starts a program, and no word can start with `(`.
        let target = self.word(depth)?;
        self.redirects.push(Redirect {
            target,
            input: false,
            copies,
            program: current.words.first().cloned(),
        });
        Some(())
    }

    /// The word at the cursor; `None` when there is none.
    fn word(&mut self, depth: usize) -> Option<Word> {
        let mut word = Word {
            start: self.at,
            ..Word::default()
        };
        let mut quoted = false;
        while let Some(value) = self.peek() {
            match value {
                '"' => {
                    quoted = !quoted;
                    self.at += 1;
                }
                '\\' => {
                    self.at += 1;
                    self.at += self.peek()?.len_utf8();
                }
                '`' => return None,
                '$' => self.dollar(quoted, depth, &mut word)?,
                '\'' if !quoted => {
                    let close = self.text[self.at + 1..].find('\'')?;
                    self.at += close + 2;
                }
                ' ' | '\t' | '\n' | ';' | '&' | '|' | '<' | '>' | ')' if !quoted => break,
                '(' if !quoted => return None,
                _ => self.at += value.len_utf8(),
            }
        }
        word.end = self.at;
        (!quoted && word.end > word.start).then_some(word)
    }

    fn dollar(&mut self, quoted: bool, depth: usize, word: &mut Word) -> Option<()> {
        let start = self.at;
        if self.starts("$((") || self.starts("$[") {
            return None;
        }
        if self.starts("$(") {
            self.at += 2;
            self.list(true, depth + 1)?;
            word.substitutions.push((start, self.at));
        } else if self.starts("${") {
            let close = self.text[start..].find('}')?;
            if self.text[start + 2..start + close].contains(['$', '`', '"', '\'', '\\', '{']) {
                return None;
            }
            self.at += close + 1;
        } else if !quoted && (self.starts("$'") || self.starts("$\"")) {
            return None;
        } else {
            self.at += 1;
        }
        Some(())
    }
}

#[cfg(test)]
#[path = "simple_commands_tests.rs"]
mod tests;
