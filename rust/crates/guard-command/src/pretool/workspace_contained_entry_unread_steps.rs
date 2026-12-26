//! What brings a loop without a pause closer to its end: a change to a name
//! that its question or one of its ways out reads.

use super::{is_assignment, program_name, program_words, Command, Token, HIDDEN};

/// Stands for the arguments the shell was given, which `shift` moves along.
const ARGUMENTS: &str = "@";
const TESTS: [&str; 3] = ["[", "[[", "test"];

/// The names that the loop `tokens` starts with asks about, in its question,
/// its tests and its `case` words. One that the loop also sets afresh is left
/// out, since a change to it does not last.
pub(super) fn asked_of(tokens: &[Token<'_>]) -> Vec<String> {
    let mut names = Vec::new();
    let mut fresh = Vec::new();
    let mut open = 0usize;
    let mut question = false;
    let mut case = false;
    for token in tokens {
        match token {
            Token::Word(word, _) => {
                match *word {
                    "while" | "until" | "for" | "select" => {
                        question |= open == 0;
                        open += 1;
                    }
                    "do" | "{" => question = false,
                    "done" => {
                        open = open.saturating_sub(1);
                        if open == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                case = *word == "case";
            }
            Token::Simple(command, from) => {
                if case {
                    names.extend(command.raw.get(*from).into_iter().flat_map(|raw| read(raw)));
                } else if let Some(text) = &command.arithmetic {
                    names.extend(asking(text));
                } else if question || tests(command, *from) {
                    names.extend(shown(command, *from).flat_map(read));
                }
                for (name, value) in assignments(command, *from) {
                    if !read(value).iter().any(|read| read == name) {
                        fresh.push(name.to_owned());
                    }
                }
                case = false;
            }
            _ => {}
        }
    }
    names.retain(|name| !fresh.contains(name));
    names
}

/// Whether `command` changes one of `names` by what it held before.
pub(super) fn changed(command: &Command, from: usize, names: &[String]) -> bool {
    let known = |name: &str| names.iter().any(|known| known == name);
    if command
        .arithmetic
        .as_deref()
        .is_some_and(|text| counts(text, names))
        || shown(command, from).any(|raw| raw.contains("$((") && counts(raw, names))
        || assignments(command, from)
            .any(|(name, value)| known(name) && read(value).iter().any(|read| read == name))
    {
        return true;
    }
    let words = &command.words[from.min(command.words.len())..];
    match program_words(words).ok().and_then(<[String]>::split_first) {
        Some((program, arguments)) => match program.as_str() {
            "shift" => known(ARGUMENTS),
            "let" => counts(&arguments.join(","), names),
            "cd" => known("PWD"),
            _ => false,
        },
        None => false,
    }
}

/// Whether arithmetic `text` changes one of `names` by what it held before.
pub(super) fn counts(text: &str, names: &[String]) -> bool {
    text.split([',', ';']).any(|part| {
        identifiers(part).any(|(start, name)| {
            if !names.iter().any(|known| known == name) {
                return false;
            }
            let before = part[..start].trim_end();
            let after = part[start + name.len()..].trim_start();
            if ["++", "--"]
                .iter()
                .any(|sign| before.ends_with(sign) || after.starts_with(sign))
            {
                return true;
            }
            if ["+=", "-=", "*=", "/=", "<<=", ">>="]
                .iter()
                .any(|sign| after.starts_with(sign))
            {
                return true;
            }
            after
                .strip_prefix('=')
                .filter(|value| !value.starts_with('='))
                .is_some_and(|value| identifiers(value).any(|(_, read)| read == name))
        })
    })
}

/// The names arithmetic asks about: of a `for`, only its middle part does.
fn asking(text: &str) -> Vec<String> {
    let parts: Vec<&str> = text.split(';').collect();
    let asked = if parts.len() == 3 { parts[1] } else { text };
    identifiers(asked)
        .map(|(_, name)| name.to_owned())
        .collect()
}

fn tests(command: &Command, from: usize) -> bool {
    let words = &command.words[from.min(command.words.len())..];
    program_words(words)
        .ok()
        .and_then(<[String]>::first)
        .is_some_and(|program| TESTS.contains(&program_name(program).as_str()))
}

/// The words of `command` in which the shell decides some of the text.
fn shown(command: &Command, from: usize) -> impl Iterator<Item = &str> {
    let words = command.words.iter().zip(&command.raw).skip(from);
    words
        .filter(|(word, _)| word.contains(HIDDEN))
        .map(|(_, raw)| raw.as_str())
}

/// The assignments that last: ones no program follows, or that a builtin
/// which declares names is given.
fn assignments(command: &Command, from: usize) -> impl Iterator<Item = (&str, &str)> {
    let declares = ["declare", "export", "local", "typeset"];
    let words = command.words.get(from..).unwrap_or_default();
    let last = words.iter().all(|word| is_assignment(word))
        || words
            .first()
            .is_some_and(|word| declares.contains(&word.as_str()));
    let raw = command.raw.get(from..).unwrap_or_default();
    raw.iter()
        .filter(move |raw| last && is_assignment(raw))
        .filter_map(|raw| raw.split_once('='))
        // `n+=1` keeps what it held, but only makes a text longer.
        .filter(|(name, _)| !name.ends_with('+'))
}

/// The names a word's expansions read, those inside its substitutions too.
fn read(raw: &str) -> Vec<String> {
    if raw.contains("((") {
        return identifiers(raw).map(|(_, name)| name.to_owned()).collect();
    }
    let mut names = Vec::new();
    for (at, _) in raw.match_indices('$') {
        let rest = raw[at + 1..].trim_start_matches('{');
        if rest.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '@' | '*')) {
            names.push(ARGUMENTS.to_owned());
        } else if let Some(length) = rest.strip_prefix('#') {
            // `${#name}` is how long it is, and `$#` how many there are.
            match identifiers(length).next() {
                Some((0, name)) => names.push(name.to_owned()),
                _ => names.push(ARGUMENTS.to_owned()),
            }
        } else if let Some((0, name)) = identifiers(rest).next() {
            names.push(name.to_owned());
        }
    }
    names
}

/// The words of `text` that may be names, and where each starts.
fn identifiers(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let is_part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.split(move |c| !is_part(c))
        .filter(|word| !word.is_empty() && !word.starts_with(|c: char| c.is_ascii_digit()))
        .map(move |word| (word.as_ptr() as usize - text.as_ptr() as usize, word))
}
