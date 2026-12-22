//! The parts of an unread command, written so the screens can read them.

use super::lexer::{Command, Join, HIDDEN};
use super::{program_words, Reading, KEYWORDS};

/// Whether a command can be written out for the screens as it stands.
pub(super) fn can_be_handed_on(command: &Command) -> bool {
    command.heredocs.is_empty()
        && command.here_string.is_none()
        && command
            .words
            .iter()
            .chain(&command.inputs)
            .all(|word| !word.contains(HIDDEN))
}

pub(super) fn fill(commands: &[Command], reading: &mut Reading) {
    let mut text = String::new();
    let mut join = Join::Then;
    for command in commands {
        reading
            .words
            .extend(command.words.iter().chain(&command.inputs).cloned());
        let tokens = tokens(command);
        if tokens.is_empty() {
            continue;
        }
        if !command.heredocs.is_empty() || command.here_string.is_some() {
            for (body, quoted) in &command.heredocs {
                let mark = if *quoted {
                    "'GUARD_BODY'"
                } else {
                    "GUARD_BODY"
                };
                reading.fed.push(format!(
                    "{} <<{mark}\n{}GUARD_BODY\n",
                    tokens.join(" "),
                    body.replace(HIDDEN, "x")
                ));
            }
            join = Join::Then;
            continue;
        }
        if !text.is_empty() {
            text.push_str(match join {
                Join::Then => "; ",
                Join::And => " && ",
                Join::Or => " || ",
                Join::Pipe => " | ",
            });
        }
        text.push_str(&tokens.join(" "));
        join = command.join;
    }
    reading.parts = (!text.is_empty()).then_some(text);
}

/// The command without the keywords in front of it, or nothing for a loop
/// header or a line of keywords. A file read through `<` is fed by `cat`,
/// which means the same and lets the screens see the file.
fn tokens(command: &Command) -> Vec<String> {
    let start = command
        .words
        .iter()
        .position(|word| !(KEYWORDS.contains(&word.as_str()) || word == "while"))
        .unwrap_or(command.words.len());
    let words = &command.words[start..];
    let header = words
        .first()
        .is_some_and(|word| word == "for" || word == "select");
    if words.is_empty() || header {
        return Vec::new();
    }
    let mut tokens: Vec<String> = words
        .iter()
        .zip(&command.raw[start..])
        .map(|(word, raw)| {
            if word.contains(HIDDEN) {
                plain(word)
            } else {
                raw.clone()
            }
        })
        .collect();
    let runs = program_words(words).is_ok_and(|words| !words.is_empty());
    if runs && !command.piped_in && !command.inputs.is_empty() {
        let mut fed = vec!["cat".to_owned()];
        fed.extend(command.inputs.iter().map(|word| plain(word)));
        fed.push("|".to_owned());
        tokens.splice(0..0, fed);
    }
    tokens
}

/// `word` quoted, with a plain letter where the shell decides the text. An
/// assignment keeps its name outside the quotes.
fn plain(word: &str) -> String {
    let word = word.replace(HIDDEN, "x");
    let quote = |text: &str| format!("'{}'", text.replace('\'', "'\\''"));
    match word.split_once('=') {
        Some((name, value))
            if !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') =>
        {
            format!("{name}={}", quote(value))
        }
        _ => quote(&word),
    }
}
