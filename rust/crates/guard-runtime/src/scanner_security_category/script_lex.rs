//! Non-executing TypeScript lexical spans, in Unicode scalar offsets.
//! A malformed or ambiguous script makes its entire lexical claim unavailable.
use super::unicode_profile::word;

type Span = (usize, usize);
fn space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}
fn line_end(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}
fn starts(cs: &[char], i: usize, needle: &str) -> bool {
    cs.get(i..).is_some_and(|rest| {
        rest.iter()
            .copied()
            .zip(needle.chars())
            .all(|(a, b)| a == b)
            && rest.len() >= needle.chars().count()
    })
}
fn string_end(cs: &[char], start: usize) -> Option<usize> {
    let quote = cs[start];
    let mut i = start + 1;
    while i < cs.len() {
        match cs[i] {
            '\\' => i += if starts(cs, i, "\\\r\n") { 3 } else { 2 },
            c if c == quote => return Some(i + 1),
            '\n' | '\r' => return None,
            _ => i += 1,
        }
    }
    None
}
fn regex_end(cs: &[char], start: usize) -> Option<usize> {
    let mut i = start + 1;
    let mut in_class = false;
    while i < cs.len() {
        let c = cs[i];
        if line_end(c) {
            return None;
        }
        match c {
            '\\' => {
                i += 1;
                if cs.get(i).is_some_and(|&c| line_end(c)) {
                    return None;
                }
            }
            '[' => in_class = true,
            ']' => in_class = false,
            '/' if !in_class => return Some(i + 1),
            _ => {}
        }
        i += 1;
    }
    None
}
fn template_end(cs: &[char], start: usize) -> Option<(usize, bool)> {
    let mut i = start;
    while i < cs.len() {
        match cs[i] {
            '\\' => i += 2,
            '`' => return Some((i + 1, false)),
            '$' if cs.get(i + 1) == Some(&'{') => return Some((i + 2, true)),
            _ => i += 1,
        }
    }
    None
}
fn name_end(cs: &[char], start: usize) -> Option<usize> {
    if !cs
        .get(start)
        .is_some_and(|&c| word(c) || matches!(c, '$' | '#'))
    {
        return None;
    }
    let mut i = start + 1;
    while cs
        .get(i)
        .is_some_and(|&c| word(c) || matches!(c, '$' | '#'))
    {
        i += 1;
    }
    Some(i)
}
fn number_end(cs: &[char], start: usize) -> Option<usize> {
    if !cs.get(start).is_some_and(char::is_ascii_digit) {
        return None;
    }
    if cs[start] == '0'
        && cs
            .get(start + 1)
            .is_some_and(|c| matches!(c, 'x' | 'X' | 'b' | 'B' | 'o' | 'O'))
        && cs
            .get(start + 2)
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
    {
        let mut i = start + 3;
        while cs
            .get(i)
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
        {
            i += 1;
        }
        return Some(i);
    }
    let digit = |c: &char| c.is_ascii_digit() || *c == '_';
    let mut i = start + 1;
    while cs.get(i).is_some_and(digit) {
        i += 1;
    }
    if cs.get(i) == Some(&'.') {
        i += 1;
        while cs.get(i).is_some_and(digit) {
            i += 1;
        }
    }
    if cs.get(i).is_some_and(|c| matches!(c, 'e' | 'E')) {
        let mut j = i + 1;
        if cs.get(j).is_some_and(|c| matches!(c, '+' | '-')) {
            j += 1;
        }
        let b = j;
        while cs.get(j).is_some_and(digit) {
            j += 1;
        }
        if j > b {
            i = j;
        }
    }
    if cs.get(i) == Some(&'n') {
        i += 1;
    }
    Some(i)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Before {
    Value,
    Operator,
    Unsure,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Opening {
    Paren,
    Square,
    Brace,
    Condition,
    Unsure,
    Template,
}

const REGEX_AFTER_WORDS: &[&str] = &[
    "return",
    "typeof",
    "instanceof",
    "in",
    "case",
    "do",
    "else",
    "void",
    "delete",
    "throw",
];
const UNSURE_WORDS: &[&str] = &[
    "of", "yield", "await", "async", "as", "default", "extends", "let", "static",
];
const CONDITION_WORDS: &[&str] = &["if", "while", "for", "with"];
const TAG_AFTER_WORDS: &[&str] = &[
    "return", "default", "case", "yield", "await", "else", "do", "in", "of", "typeof", "void",
    "delete", "throw", "new",
];

struct Reader<'a> {
    content: &'a [char],
    comments: Vec<Span>,
    texts: Vec<Span>,
    before: Before,
    // Only known syntactic words and a dot affect subsequent parsing.
    last_word: Option<&'static str>,
    line_broken: bool,
    finished: bool,
    open: Vec<Opening>,
}

fn recognized_word(cs: &[char]) -> Option<&'static str> {
    REGEX_AFTER_WORDS
        .iter()
        .chain(UNSURE_WORDS)
        .chain(CONDITION_WORDS)
        .chain(["satisfies"].iter())
        .copied()
        .find(|w| cs.iter().copied().eq(w.chars()))
}

impl<'a> Reader<'a> {
    fn new(content: &'a [char]) -> Self {
        Self {
            content,
            comments: vec![],
            texts: vec![],
            before: Before::Operator,
            last_word: None,
            line_broken: false,
            finished: false,
            open: vec![],
        }
    }
    fn literal(&mut self, end: Option<usize>) -> Option<usize> {
        self.before = Before::Value;
        self.last_word = None;
        end
    }
    fn quoted(&mut self, start: usize, end: Option<usize>) -> Option<usize> {
        if let Some(end) = end {
            self.texts.push((start + 1, end - 1));
        }
        self.literal(end)
    }
    fn template(&mut self, start: usize) -> Option<usize> {
        let (end, interpolation) = template_end(self.content, start)?;
        self.texts
            .push((start, end - if interpolation { 2 } else { 1 }));
        self.last_word = None;
        self.before = if interpolation {
            self.open.push(Opening::Template);
            Before::Operator
        } else {
            Before::Value
        };
        Some(end)
    }
    fn slash(&mut self, index: usize) -> Option<usize> {
        let cs = self.content;
        if starts(cs, index, "//") {
            let end = cs[index..]
                .iter()
                .position(|&c| line_end(c))
                .map_or(cs.len(), |i| i + index);
            self.comments.push((index, end));
            return Some(end);
        }
        if starts(cs, index, "/*") {
            let close = cs[index + 2..].windows(2).position(|x| x == ['*', '/'])?;
            let end = index + 2 + close + 2;
            self.comments.push((index, end));
            return Some(end);
        }
        if self.before == Before::Operator {
            return self.quoted(index, regex_end(cs, index));
        }
        if self.before == Before::Unsure || self.line_broken {
            return None;
        }
        self.before = Before::Operator;
        self.last_word = None;
        Some(index + 1)
    }
    fn bracket(&mut self, index: usize) -> Option<usize> {
        let c = self.content[index];
        match c {
            '(' | '[' | '{' => {
                let opening = match c {
                    '(' if self.last_word.is_some_and(|w| CONDITION_WORDS.contains(&w)) => {
                        Opening::Condition
                    }
                    '(' if self.last_word.is_some_and(|w| UNSURE_WORDS.contains(&w)) => {
                        Opening::Unsure
                    }
                    '(' => Opening::Paren,
                    '[' => Opening::Square,
                    _ => Opening::Brace,
                };
                self.open.push(opening);
                self.before = Before::Operator;
            }
            _ => {
                let opened = self.open.pop()?;
                if c == '}' && opened == Opening::Template {
                    return self.template(index + 1);
                }
                if !matches!(
                    (c, opened),
                    (')', Opening::Paren | Opening::Condition | Opening::Unsure)
                        | (']', Opening::Square)
                        | ('}', Opening::Brace)
                ) {
                    return None;
                }
                self.before = match opened {
                    Opening::Condition => Before::Operator,
                    Opening::Unsure | Opening::Brace => Before::Unsure,
                    _ => Before::Value,
                };
            }
        }
        self.last_word = None;
        Some(index + 1)
    }
    fn name(&mut self, start: usize, end: usize) -> usize {
        let member = self.last_word == Some(".");
        let names_a_type = matches!(self.last_word, Some("as" | "satisfies"));
        self.last_word = if member {
            None
        } else {
            recognized_word(&self.content[start..end])
        };
        self.before = if member {
            Before::Value
        } else if names_a_type || self.last_word.is_some_and(|w| UNSURE_WORDS.contains(&w)) {
            Before::Unsure
        } else if self
            .last_word
            .is_some_and(|w| REGEX_AFTER_WORDS.contains(&w))
        {
            Before::Operator
        } else {
            Before::Value
        };
        end
    }
    fn step(&mut self, i: usize) -> Option<usize> {
        let cs = self.content;
        let c = cs[i];
        if space(c) || c == '\u{feff}' {
            return Some(i + 1);
        }
        match c {
            '\'' | '"' => return self.quoted(i, string_end(cs, i)),
            '`' => return self.template(i + 1),
            '/' => return self.slash(i),
            '(' | ')' | '[' | ']' | '{' | '}' => return self.bracket(i),
            '\\' => return None,
            _ => {}
        }
        if self.last_word != Some(".") {
            if let Some(end) = number_end(cs, i) {
                if name_end(cs, end).is_some() {
                    return None;
                }
                return self.literal(Some(end));
            }
        }
        if let Some(end) = name_end(cs, i) {
            return Some(self.name(i, end));
        }
        if starts(cs, i, "++") || starts(cs, i, "--") {
            self.before = Before::Unsure;
            self.last_word = None;
            return Some(i + 2);
        }
        let marks_value = c == '!' && self.before == Before::Value;
        let closes_type = c == '>' && (i == 0 || cs[i - 1] != '=');
        self.before = if marks_value || closes_type {
            Before::Unsure
        } else {
            Before::Operator
        };
        let ellipsis = starts(cs, i, "...");
        self.last_word = if c == '.' && !ellipsis {
            Some(".")
        } else {
            None
        };
        Some(i + if ellipsis { 3 } else { 1 })
    }
    fn read(&mut self) -> bool {
        let mut i = if self.content.starts_with(&['#', '!']) {
            self.content
                .iter()
                .position(|&c| line_end(c))
                .unwrap_or(self.content.len())
        } else {
            0
        };
        while i < self.content.len() {
            let comments = self.comments.len();
            let Some(end) = self.step(i) else {
                return false;
            };
            let piece = &self.content[i..end];
            if self.comments.len() > comments
                || piece.iter().all(|c| matches!(c, '\u{feff}' | ' ' | '\t'))
            {
                self.line_broken |= piece.iter().any(|&c| line_end(c));
            } else {
                self.line_broken = piece.iter().all(|&c| space(c))
                    && (self.line_broken || piece.len() == 1 && line_end(piece[0]));
            }
            i = end;
        }
        self.finished = true;
        self.open.is_empty()
    }
    fn spans(mut self) -> Vec<Span> {
        self.comments.extend(self.texts);
        self.comments.sort_unstable();
        self.comments
    }
}

fn legacy_comment_at(cs: &[char], i: usize) -> bool {
    starts(cs, i, "<!--") || starts(cs, i, "-->") || starts(cs, i, "--!>")
}
fn has_legacy_comment(cs: &[char]) -> bool {
    (0..cs.len()).any(|i| legacy_comment_at(cs, i))
}
fn legacy_comment_outside(cs: &[char], spans: &[Span]) -> bool {
    let mut span_index = 0;
    for i in 0..cs.len() {
        while spans.get(span_index).is_some_and(|&(_, end)| end <= i) {
            span_index += 1;
        }
        if legacy_comment_at(cs, i) {
            let n = if starts(cs, i, "<!--") || starts(cs, i, "--!>") {
                4
            } else {
                3
            };
            // Blanking a character in the marker makes it no longer match.
            if !spans
                .get(span_index)
                .is_some_and(|&(start, end)| start < i + n && end > i)
            {
                return true;
            }
        }
    }
    false
}

pub(crate) fn script_text_spans(content: &str) -> Option<Vec<Span>> {
    let cs = content.chars().collect::<Vec<_>>();
    let mut reader = Reader::new(&cs);
    if !reader.read() {
        return None;
    }
    let spans = reader.spans();
    if has_legacy_comment(&cs) && legacy_comment_outside(&cs, &spans) {
        return None;
    }
    Some(spans)
}

fn first_tag(cs: &[char]) -> usize {
    // Python's leftmost-match regex can start before '<' for a keyword.
    for i in 0..cs.len() {
        let previous = i.checked_sub(1).and_then(|p| cs.get(p)).copied();
        if cs[i] == '<' && !previous.is_some_and(|c| word(c) || c == '$') {
            return i;
        }
        if matches!(
            cs[i],
            'r' | 'd' | 'c' | 'y' | 'a' | 'e' | 'i' | 'o' | 't' | 'v' | 'n'
        ) && !previous.is_some_and(|c| word(c) || matches!(c, '$' | '.'))
        {
            for keyword in TAG_AFTER_WORDS {
                if starts(cs, i, keyword) && cs.get(i + keyword.len()) == Some(&'<') {
                    return i;
                }
            }
        }
    }
    cs.len()
}
pub(crate) fn code_before_tags(content: &str) -> Option<(usize, Vec<Span>)> {
    let cs = content.chars().collect::<Vec<_>>();
    let end = first_tag(&cs);
    let mut reader = Reader::new(&cs[..end]);
    reader.read();
    if !reader.finished || has_legacy_comment(&cs[..end]) {
        return None;
    }
    Some((end, reader.spans()))
}
