//! The commands of a text, for the spellings that must know every one of them.

use super::{below, plain};

/// Redirections that name no file of the project.
const QUIET: [&str; 6] = [
    "2>&1",
    "2>/dev/null",
    "2> /dev/null",
    "&>/dev/null",
    ">/dev/null",
    "> /dev/null",
];

pub(super) struct Word {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) text: String,
    /// Written without quotes.
    pub(super) bare: bool,
}

pub(super) type Pipeline = Vec<Vec<Word>>;

pub(super) fn absolute(word: &str, workspace: &str, home: &str) -> Option<String> {
    if let Some(rest) = word.strip_prefix("~/") {
        return home.chars().all(plain).then(|| below(rest, home)).flatten();
    }
    match word.strip_prefix('/') {
        Some(rest) => below(rest, "/"),
        None => below(word, workspace),
    }
}

/// A filter whose arguments name no file.
pub(super) fn filters_its_input(stage: &[Word]) -> bool {
    let Some((program, arguments)) = stage.split_first() else {
        return false;
    };
    let mut arguments = arguments.iter().map(|word| word.text.as_str());
    let count = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let flags = |text: &str, known: &str| {
        text.strip_prefix('-')
            .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| known.contains(c)))
    };
    match program.text.as_str() {
        "head" | "tail" => {
            let mut takes_count = false;
            arguments.all(|text| {
                let read = if takes_count {
                    count(text.trim_start_matches('+'))
                } else {
                    flags(text, "nc0123456789")
                };
                takes_count = !takes_count && matches!(text, "-n" | "-c");
                read
            })
        }
        "wc" => arguments.all(|text| flags(text, "lwcm")),
        "sort" => arguments.all(|text| flags(text, "bdfghnruV")),
        "uniq" => arguments.all(|text| flags(text, "cdiu")),
        "grep" => {
            let rest: Vec<_> = arguments
                .skip_while(|text| flags(text, "EFicnovwx"))
                .collect();
            matches!(rest.as_slice(), [pattern] if !pattern.starts_with('-'))
        }
        _ => false,
    }
}

/// The commands of a text this reads whole, or `None`.
pub(super) fn pipelines(command: &str) -> Option<Vec<Pipeline>> {
    let mut pipelines: Vec<Pipeline> = Vec::new();
    let (mut pipeline, mut stage): (Pipeline, Vec<Word>) = Default::default();
    let mut at = 0;
    while at < command.len() {
        let rest = &command[at..];
        if rest.starts_with([' ', '\t']) {
            at += 1;
        } else if let Some(length) = quiet_redirection(rest) {
            at += length;
        } else if let Some(length) = ["&&", "||", ";", "\n"]
            .iter()
            .find_map(|end| rest.starts_with(end).then_some(end.len()))
        {
            if !stage.is_empty() {
                pipeline.push(std::mem::take(&mut stage));
                pipelines.push(std::mem::take(&mut pipeline));
            } else if !pipeline.is_empty() || !rest.starts_with('\n') {
                return None;
            }
            at += length;
        } else if rest.starts_with('|') {
            if stage.is_empty() {
                return None;
            }
            pipeline.push(std::mem::take(&mut stage));
            at += 1;
        } else {
            let word = word(command, at)?;
            at = word.end;
            stage.push(word);
        }
    }
    if !stage.is_empty() {
        pipeline.push(stage);
        pipelines.push(pipeline);
    } else if !pipeline.is_empty() {
        return None;
    }
    Some(pipelines)
}

fn quiet_redirection(rest: &str) -> Option<usize> {
    QUIET.iter().find_map(|quiet| {
        let after = rest.strip_prefix(quiet)?;
        (after.is_empty() || after.starts_with([' ', '\t', '\n', ';', '|', '&']))
            .then_some(quiet.len())
    })
}

/// The word at `start`, when the shell passes it on exactly as read here.
fn word(command: &str, start: usize) -> Option<Word> {
    let (mut text, mut bare, mut at) = (String::new(), true, start);
    while let Some(character) = command[at..].chars().next() {
        match character {
            ' ' | '\t' | '\n' | ';' | '|' | '&' => break,
            '\'' | '"' => {
                let inside = &command[at + 1..];
                let quoted = &inside[..inside.find(character)?];
                if character == '"' && quoted.contains(['$', '`', '\\']) {
                    return None;
                }
                text.push_str(quoted);
                bare = false;
                at += quoted.len() + 2;
            }
            _ => {
                // The shell expands a tilde only where a path begins.
                let tilde = character == '~'
                    && if text.is_empty() {
                        command[at..].starts_with("~/")
                    } else {
                        !text.ends_with(['=', ':'])
                    };
                let equals = character == '=' && at != start;
                if !(plain(character) || "%:,^".contains(character) || tilde || equals) {
                    return None;
                }
                text.push(character);
                at += character.len_utf8();
            }
        }
    }
    (at > start).then_some(Word {
        start,
        end: at,
        text,
        bare,
    })
}
