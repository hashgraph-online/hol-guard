//! Words, redirects and substitutions of a loop or `$(…)` text.

use super::VALUE;

#[derive(Default)]
pub(super) struct Word {
    /// The word as written, with each substitution replaced by `VALUE`.
    pub(super) raw: String,
    /// The same with quoting removed.
    pub(super) plain: String,
    pub(super) quoted: bool,
    /// Holds a parameter or a substitution.
    pub(super) expands: bool,
    /// The words of each substitution in it.
    pub(super) substituted: Vec<Vec<String>>,
}

impl Word {
    pub(super) fn is(&self, keyword: &str) -> bool {
        !self.quoted && !self.expands && self.raw == keyword
    }
}

pub(super) enum Token {
    Word(Word),
    /// `;`, `&&`, `||`, `|`, `&`, a line break or a subshell parenthesis.
    Separator,
    /// An output redirect when `true`, an input one otherwise.
    Redirect(bool),
}

pub(super) struct Reader {
    pub(super) chars: Vec<char>,
    pub(super) at: usize,
    /// Simple commands found inside substitutions, read like the outer ones.
    pub(super) inner: Vec<String>,
}

impl Reader {
    fn peek(&self, offset: usize) -> Option<char> {
        self.chars.get(self.at + offset).copied()
    }

    /// The text up to the `)` that closes a `$(` just consumed.
    fn substitution_body(&mut self) -> Option<String> {
        let start = self.at;
        let (mut depth, mut single, mut double) = (0usize, false, false);
        while let Some(character) = self.peek(0) {
            self.at += 1;
            match character {
                '\\' if !single => self.at += 1,
                '\'' if !double => single = !single,
                '"' if !single => double = !double,
                '(' if !single && !double => depth += 1,
                ')' if !single && !double => {
                    if depth == 0 {
                        return Some(self.chars[start..self.at - 1].iter().collect());
                    }
                    depth -= 1;
                }
                // A comment may hold an unmatched quote or parenthesis.
                '#' if !single && !double => return None,
                _ => {}
            }
        }
        None
    }

    fn backtick_body(&mut self) -> Option<String> {
        let start = self.at;
        while let Some(character) = self.peek(0) {
            self.at += 1;
            match character {
                '\\' => return None,
                '`' => return Some(self.chars[start..self.at - 1].iter().collect()),
                _ => {}
            }
        }
        None
    }

    fn substitute(&mut self, word: &mut Word, body: String) {
        word.raw.push_str(VALUE);
        word.plain.push_str(VALUE);
        word.expands = true;
        word.substituted.push(
            body.split(|character: char| {
                character.is_whitespace() || "\"'()|;&<>".contains(character)
            })
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect(),
        );
        self.inner.push(body);
    }

    /// A `$` form at the cursor.
    fn dollar(&mut self, word: &mut Word) -> Option<()> {
        match self.peek(1) {
            // Arithmetic is checked over the whole text before this read.
            Some('(') if self.peek(2) == Some('(') => {
                let close = crate::parser_segments::arithmetic_close(&self.chars, self.at)?;
                let spelled: String = self.chars[self.at..=close].iter().collect();
                if spelled[3..].contains("$(") || spelled.contains('`') {
                    return None;
                }
                word.raw.push_str("0");
                word.plain.push_str("0");
                word.expands = true;
                self.at = close + 1;
            }
            Some('(') => {
                self.at += 2;
                let body = self.substitution_body()?;
                self.substitute(word, body);
            }
            Some('{') => {
                let close = self.chars[self.at..]
                    .iter()
                    .position(|value| *value == '}')?;
                let spelled: String = self.chars[self.at..=self.at + close].iter().collect();
                let body = &spelled[2..spelled.len() - 1];
                // Indirection, `@P` and a nested command run what a value holds.
                if body.is_empty()
                    || body.starts_with(|value: char| value.is_whitespace() || "!|".contains(value))
                    || body.contains(['$', '`', '(', '{', '@'])
                {
                    return None;
                }
                word.raw.push_str(&spelled);
                word.plain.push_str(&spelled);
                word.expands = true;
                self.at += close + 1;
            }
            // An ANSI-C or localized word spells text this read does not.
            Some('\'' | '"') => return None,
            _ => {
                word.raw.push('$');
                word.plain.push('$');
                word.expands = true;
                self.at += 1;
            }
        }
        Some(())
    }

    fn word(&mut self) -> Option<Word> {
        let mut word = Word::default();
        let mut double = false;
        while let Some(character) = self.peek(0) {
            match character {
                '$' => {
                    self.dollar(&mut word)?;
                    continue;
                }
                '`' => {
                    self.at += 1;
                    let body = self.backtick_body()?;
                    self.substitute(&mut word, body);
                    continue;
                }
                '\\' => {
                    let next = self.peek(1)?;
                    self.at += 2;
                    if next != '\n' {
                        word.raw.push('\\');
                        word.raw.push(next);
                        word.plain.push(next);
                        word.quoted = true;
                    }
                    continue;
                }
                '"' => {
                    double = !double;
                    word.quoted = true;
                    word.raw.push('"');
                }
                '\'' if !double => {
                    self.at += 1;
                    let start = self.at;
                    while self.peek(0)? != '\'' {
                        self.at += 1;
                    }
                    let body: String = self.chars[start..self.at].iter().collect();
                    word.raw.push('\'');
                    word.raw.push_str(&body);
                    word.raw.push('\'');
                    word.plain.push_str(&body);
                    word.quoted = true;
                }
                _ if !double && (character.is_whitespace() || ";&|<>()".contains(character)) => {
                    break;
                }
                _ => {
                    word.raw.push(character);
                    word.plain.push(character);
                }
            }
            self.at += 1;
        }
        (!double).then_some(word)
    }

    pub(super) fn tokens(&mut self) -> Option<Vec<Token>> {
        let mut tokens = Vec::new();
        while let Some(character) = self.peek(0) {
            match character {
                '#' => {
                    while self.peek(0).is_some_and(|value| value != '\n') {
                        self.at += 1;
                    }
                }
                ';' | '|' | '(' | ')' | '\n' => {
                    // `((` is arithmetic and `name()` defines a function.
                    if character == '(' && matches!(self.peek(1), Some('(' | ')')) {
                        return None;
                    }
                    tokens.push(Token::Separator);
                    self.at += 1;
                }
                '&' if self.peek(1) == Some('>') => {
                    tokens.push(Token::Redirect(true));
                    self.at += 2;
                }
                '&' => {
                    tokens.push(Token::Separator);
                    self.at += 1;
                }
                '<' | '>' => {
                    // Heredocs and process substitutions are not read here.
                    if self.peek(1) == Some('(') || (character == '<' && self.peek(1) == Some('<'))
                    {
                        return None;
                    }
                    self.at += 1;
                    let mut output = character == '>';
                    while let Some(next @ ('>' | '&' | '|')) = self.peek(0) {
                        output |= next == '>';
                        self.at += 1;
                    }
                    tokens.push(Token::Redirect(output));
                }
                _ if character.is_whitespace() => self.at += 1,
                _ => {
                    let word = self.word()?;
                    // `2>` names a descriptor, not an argument.
                    let descriptor = matches!(self.peek(0), Some('<' | '>'))
                        && !word.raw.is_empty()
                        && word.raw.chars().all(|value| value.is_ascii_digit());
                    if !descriptor {
                        tokens.push(Token::Word(word));
                    }
                }
            }
        }
        Some(tokens)
    }
}
