//! What in a text is worth protecting: its values and its prose (Silent Browser Protection, B7).
//!
//! A value names one person, account or thing: an email address, a long number, a key, an
//! identifier, a home folder. Package names, versions, dates, plain words and short ticket numbers
//! are not values, because an agent sends those all day.

/// The letters and digits of a text, lowercase, with where each word starts.
pub(crate) struct Compact {
    text: String,
    words: Vec<usize>,
}

impl Compact {
    pub(crate) fn of(text: &str) -> Self {
        let mut compact = Self {
            text: String::with_capacity(text.len()),
            words: Vec::new(),
        };
        let mut inside = false;
        for character in text.chars() {
            if !character.is_alphanumeric() {
                inside = false;
                continue;
            }
            // A script without spaces starts a word at every character.
            if !inside || !character.is_ascii() {
                compact.words.push(compact.text.len());
            }
            inside = true;
            compact.text.extend(character.to_lowercase());
        }
        compact
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        self.text.as_bytes()
    }

    pub(crate) fn word_starts(&self) -> impl Iterator<Item = usize> + '_ {
        self.words.iter().copied()
    }

    pub(crate) fn char_starts(&self) -> impl Iterator<Item = usize> + '_ {
        self.text.char_indices().map(|(start, _)| start)
    }

    /// The characters from `start` that together reach `length` bytes.
    pub(crate) fn stretch(&self, start: usize, length: usize) -> Option<&[u8]> {
        let mut end = start + length;
        if end > self.text.len() {
            return None;
        }
        while !self.text.is_char_boundary(end) {
            end += 1;
        }
        Some(&self.text.as_bytes()[start..end])
    }
}

/// The shortest identifier counted as a value, in letters and digits.
const MIN_IDENTIFIER: usize = 10;
/// How long a random tag at the end of a name is. A longer one is an identifier by itself.
const TAG_LENGTH: std::ops::RangeInclusive<usize> = 4..=6;
/// The shortest and longest number counted as a value, in digits.
const NUMBER_DIGITS: std::ops::RangeInclusive<usize> = 9..=24;
/// Words that mark a line as a tool's own message. An agent searches for these (section 13).
const DIAGNOSTIC: [&str; 12] = [
    "error",
    "exception",
    "failed",
    "failure",
    "warning",
    "panicked",
    "cannot",
    "undefined",
    "traceback",
    "unexpected",
    "unresolved",
    "not found",
];

/// The lines of `text` whose prose is worth keeping. A tool's own message is not; its values are.
/// In a command's `output` one of the words is enough. A page or a file holds people's sentences
/// too, so there the line must also be built like a message: `TypeError: …`, `error[E0308]`.
pub(crate) fn lines_worth_reading(text: &str, output: bool) -> impl Iterator<Item = &str> {
    text.lines().filter(move |line| {
        line.len() >= super::browser_leak_index::PROSE_BYTES && {
            let lower = line.to_ascii_lowercase();
            !DIAGNOSTIC.iter().any(|word| {
                lower
                    .match_indices(word)
                    .any(|(at, _)| output || lower[at + word.len()..].starts_with([':', '[', '(']))
            })
        }
    })
}

/// One value, as its lowercase letters and digits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Value {
    pub(crate) text: String,
    /// A machine's name for something, such as a run number or a record id. An address may carry
    /// one for its own site; an email address or a home folder is never the site's own.
    pub(crate) identifier: bool,
    /// The address as written, if it is one of an email. A mark before it may belong to it or to
    /// the text around it, so then it is here with and without.
    pub(crate) emails: Vec<String>,
}

/// The values in `text`.
pub(crate) fn values(text: &str) -> Vec<Value> {
    let mut found = Vec::new();
    for line in text.lines() {
        spaced_numbers(line, &mut found);
        for chunk in line.split(|character: char| {
            character.is_whitespace() || "\"'`<>()[]{},;|".contains(character)
        }) {
            home_folder(chunk, &mut found);
            for written in chunk.split(['/', '\\', '?', '&', '=', '#']) {
                let mark = |character: char| !character.is_alphanumeric();
                let part = written.trim_matches(mark);
                let mut emails: Vec<_> = email(part).into_iter().collect();
                if !emails.is_empty() {
                    let marked = email(written.trim_end_matches(mark));
                    emails.extend(marked.filter(|marked| *marked != emails[0]));
                }
                if !emails.is_empty() || is_identifier(part) {
                    found.push(Value {
                        text: compact(part),
                        identifier: emails.is_empty(),
                        emails,
                    });
                }
            }
        }
    }
    found
}

fn compact(text: &str) -> String {
    text.chars()
        .filter(|character| character.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// `part` as an email address, if it is one.
pub(crate) fn email(part: &str) -> Option<String> {
    is_email(part).then(|| part.to_lowercase())
}

pub(crate) fn is_email(part: &str) -> bool {
    part.split_once('@').is_some_and(|(name, host)| {
        !name.is_empty()
            && !host.contains('@')
            && host
                .rsplit_once('.')
                .is_some_and(|(label, end)| !label.is_empty() && end.len() >= 2)
            // `package@1.2.3` names a version.
            && !host.starts_with(|character: char| character.is_ascii_digit())
    })
}

/// A key, token or record number: letters and digits mixed inside one piece, or many digits.
pub(crate) fn is_identifier(part: &str) -> bool {
    let letters = part.bytes().filter(u8::is_ascii_alphabetic).count();
    let digits = part.bytes().filter(u8::is_ascii_digit).count();
    if letters + digits < MIN_IDENTIFIER || letters == 0 {
        return false;
    }
    // `package@1.2.3-b85c` names a version, however short its tag is.
    let version = part.split_once('@').is_some_and(|(_, version)| {
        version.starts_with(|character: char| character.is_ascii_digit())
    });
    if !version && ends_in_a_tag(part) {
        return true;
    }
    if digits < 3 {
        return false;
    }
    if is_commit(part) {
        return false;
    }
    let dated = part.split(['-', '_', '.', ':']).any(is_date);
    let mixed = part
        .split(['-', '_', '.', ':', '+'])
        .any(|piece| switches(piece) >= if piece.len() >= 8 { 2 } else { 3 });
    mixed || (digits >= 6 && !dated && part.split(['-', '_']).count() <= 5)
}

/// A name made unique by a short random tag, such as `ticket-page-4f1b`. Words that carry digits
/// (`a11y`, `utf8`, `16gb`) are not tags: a tag mixes more, or is written in hexadecimal.
pub(crate) fn ends_in_a_tag(part: &str) -> bool {
    let Some((name, tag)) = part.rsplit_once(['-', '_']) else {
        return false;
    };
    name.bytes().any(|byte| byte.is_ascii_alphabetic())
        && TAG_LENGTH.contains(&tag.len())
        && tag.bytes().all(|byte| byte.is_ascii_alphanumeric())
        && tag.bytes().filter(u8::is_ascii_digit).count() >= 2
        && (switches(tag) >= 3
            || (switches(tag) == 2 && tag.bytes().all(|byte| byte.is_ascii_hexdigit())))
}

/// A version-control commit name, long or short. It is published with the code it names (B7).
fn is_commit(part: &str) -> bool {
    (part.len() <= 12 || part.len() == 40)
        && part
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn switches(piece: &str) -> usize {
    let bytes = piece.as_bytes();
    bytes
        .windows(2)
        .filter(|pair| pair[0].is_ascii_digit() != pair[1].is_ascii_digit())
        .count()
}

fn is_date(digits: &str) -> bool {
    matches!(digits.len(), 8 | 12 | 14)
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits.starts_with("19") || digits.starts_with("20"))
}

/// `2026-12-25`, with or without a time after it.
fn is_timestamp(number: &str) -> bool {
    let number = number.trim_start().as_bytes();
    number.len() >= 10
        && matches!(&number[..2], b"19" | b"20")
        && number[4] == b'-'
        && number[7] == b'-'
}

/// Phone, card and account numbers, written with or without spaces and dashes.
fn spaced_numbers(line: &str, found: &mut Vec<Value>) {
    for run in
        line.split(|character: char| !(character.is_ascii_digit() || " -().+".contains(character)))
    {
        // Two spaces separate columns rather than groups of one number.
        for number in run.split("  ") {
            let digits: String = number.chars().filter(char::is_ascii_digit).collect();
            if NUMBER_DIGITS.contains(&digits.len()) && !is_date(&digits) && !is_timestamp(number) {
                found.push(Value {
                    text: digits,
                    identifier: true,
                    emails: Vec::new(),
                });
            }
        }
    }
}

/// The home folder a path starts with, down to its first folder: it names a person.
fn home_folder(chunk: &str, found: &mut Vec<Value>) {
    let chunk = chunk.replace('\\', "/");
    for root in ["/Users/", "/home/"] {
        let Some(at) = chunk.find(root) else {
            continue;
        };
        let mut folders = chunk[at + root.len()..].split('/');
        if let (Some(name), Some(first)) = (folders.next(), folders.next()) {
            if !name.is_empty() && !first.is_empty() {
                found.push(Value {
                    text: compact(&format!("{root}{name}{first}")),
                    identifier: false,
                    emails: Vec::new(),
                });
            }
        }
    }
}

#[cfg(test)]
#[path = "browser_leak_values_tests.rs"]
mod tests;
