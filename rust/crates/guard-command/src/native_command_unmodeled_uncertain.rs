//! Keep a loop or a substitution reviewable when the matcher is only unsure.
//!
//! The unmodeled floor refuses many ordinary loops and `$(…)` values, and a
//! refusal here became a block with no approval to give. This reader splits
//! such a text into the simple commands it spells. When every one of them only
//! reads and prints, no setting loads code, no operand looks private and no
//! credential is handed to another program, the text takes a review, and the
//! extension rules that match any one of those commands still apply on top of
//! it. Anything this reader does not follow keeps the refusal.

use std::collections::BTreeSet;

#[path = "native_command_unmodeled_uncertain_reader.rs"]
mod reader;
use reader::{Reader, Token, Word};

use crate::command_compatibility::{
    code_or_redirect_environment_name, credential_routing_environment_name,
};

/// Simple commands read before the text is left refused.
const MAX_COMMANDS: usize = 48;
const MAX_TEXT: usize = 8 * 1024;
const MAX_DEPTH: usize = 4;

/// The word a substitution leaves where it stood.
const VALUE: &str = "VALUE";

/// Programs that only read and print. Anything else keeps the refusal.
const READERS: &str = "[ : basename cat cd cut date dirname echo false grep head ls \
    printf pwd read seq sleep sort tail test tr true wc";
/// Git subcommands that only read, named directly after `git`.
const GIT_READS: &str = "diff log ls-files rev-parse show status";
/// Words in an operand that may point at private material.
const PRIVATE_PARTS: &[&str] = &[
    "~",
    "HOME",
    "credential",
    "secret",
    "password",
    "passphrase",
    "id_rsa",
    "id_ed25519",
    ".pem",
    ".key",
];

/// A setting a program's own command line may receive from its own login.
const OWN_CREDENTIALS: &[(&str, &str)] = &[("GH_TOKEN", "gh"), ("GITHUB_TOKEN", "gh")];

/// Words in a substitution that print a stored credential.
const CREDENTIAL_WORDS: &[&str] = &["token", "secret", "password", "credential", "passphrase"];

/// What the whole text spells.
#[derive(Default)]
pub(super) struct Uncertain {
    /// Each simple command, rebuilt without settings, keywords and redirects.
    pub(super) commands: Vec<String>,
    /// The programs those commands start.
    pub(super) programs: BTreeSet<String>,
}

fn setting_name(word: &Word) -> Option<&str> {
    let (name, _) = word.raw.split_once('=')?;
    let name = name.strip_suffix('+').unwrap_or(name);
    let name = name.split('[').next().unwrap_or(name);
    (!name.is_empty()
        && !name.starts_with(|value: char| value.is_ascii_digit())
        && name
            .chars()
            .all(|value| value.is_ascii_alphanumeric() || value == '_'))
    .then_some(name)
}

fn loads_code(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper == "IFS" || code_or_redirect_environment_name(&upper)
}

fn prints_a_credential(words: &[String]) -> bool {
    words.iter().any(|word| {
        let lower = word.to_ascii_lowercase();
        CREDENTIAL_WORDS.iter().any(|known| lower.contains(known))
    })
}

/// A program spelled as a bare literal name, so no local file stands in.
fn literal_program(word: &Word) -> Option<String> {
    if matches!(word.plain.as_str(), "[" | ":") {
        return Some(word.plain.clone());
    }
    let bare = !word.expands
        && !word.plain.is_empty()
        && !word.plain.starts_with('-')
        && word
            .plain
            .chars()
            .all(|value| value.is_ascii_alphanumeric() || "_-".contains(value));
    bare.then(|| word.plain.clone())
}

/// A hidden or home path, or a name that reads like a credential.
fn private_looking(text: &str) -> bool {
    PRIVATE_PARTS.iter().any(|part| text.contains(part))
        || text
            .split(['/', '=', ':'])
            .any(|part| part.len() > 1 && part.starts_with('.') && part != "..")
        || text.split('/').any(|part| part == "..")
}

/// Whether `program` with these arguments only reads and prints.
fn only_reads(program: &str, arguments: &[Word], captured: bool) -> bool {
    let first = arguments.first().map(|word| word.plain.as_str());
    let second = arguments.get(1).map(|word| word.plain.as_str());
    let any = |test: fn(&str) -> bool| arguments.iter().any(|word| test(&word.plain));
    match program {
        "git" => {
            first.is_some_and(|name| {
                GIT_READS
                    .split_ascii_whitespace()
                    .any(|known| known == name)
            }) && !any(|word| {
                word.starts_with("--output") || word == "--ext-diff" || word == "--textconv"
            })
        }
        "gh" => {
            // A login's own token may be captured; printing it may not.
            captured && first == Some("auth") && second == Some("token")
                || matches!(first, Some("pr" | "issue" | "run" | "release"))
                    && matches!(second, Some("view" | "list" | "checks" | "status" | "diff"))
        }
        "find" => !any(|word| {
            ["-delete", "-exec", "-execdir", "-ok", "-okdir"].contains(&word)
                || word.starts_with("-fprint")
                || word == "-fls"
        }),
        _ => {
            READERS
                .split_ascii_whitespace()
                .any(|known| known == program)
                && match program {
                    "sort" => !any(|word| {
                        word.starts_with("-o")
                            || word.starts_with("--o")
                            || word.starts_with("--compress")
                    }),
                    "printf" => !any(|word| word.starts_with("-v")),
                    "date" => !any(|word| word.starts_with("-s") || word.starts_with("--set")),
                    "read" => !arguments
                        .iter()
                        .any(|word| word.expands || loads_code(&word.plain)),
                    _ => true,
                }
        }
    }
}

/// One simple command: its words and its redirects, already checked.
fn read_command(
    words: &[Word],
    read: &mut Uncertain,
    open: &mut Vec<&'static str>,
    captured: bool,
) -> Option<()> {
    let mut index = 0;
    while let Some(word) = words.get(index) {
        if word.is("for") {
            let name = words.get(index + 1)?;
            if loads_code(&name.plain) || words.get(index + 2).is_some_and(|next| !next.is("in")) {
                return None;
            }
            open.push("do");
            // The words of a list are data; a credential may not be among them.
            return (!words[index..]
                .iter()
                .flat_map(|word| &word.substituted)
                .any(|inner| prints_a_credential(inner)))
            .then_some(());
        }
        if word.is("while") || word.is("until") {
            open.push("do");
        } else if word.is("if") {
            open.push("then");
        } else if word.is("do") {
            (open.pop()? == "do").then_some(())?;
            open.push("done");
        } else if word.is("then") {
            (open.pop()? == "then").then_some(())?;
            open.push("fi");
        } else if word.is("done") || word.is("fi") {
            let expected = if word.is("done") { "done" } else { "fi" };
            (open.pop()? == expected).then_some(())?;
        } else if word.is("elif") {
            (open.pop()? == "fi").then_some(())?;
            open.push("then");
        } else if word.is("case") || word.is("select") {
            return None;
        } else if !["else", "!", "time", "nohup", "command", "builtin", "{", "}"]
            .iter()
            .any(|prefix| word.is(prefix))
        {
            break;
        }
        // `command -v name` looks a name up and runs nothing.
        if word.is("command")
            && words
                .get(index + 1)
                .is_some_and(|next| next.is("-v") || next.is("-V"))
        {
            break;
        }
        index += 1;
    }
    let mut settings = Vec::new();
    while let Some(name) = words.get(index).and_then(setting_name) {
        if loads_code(name) {
            return None;
        }
        settings.push((name.to_ascii_uppercase(), &words[index]));
        index += 1;
    }
    let rest = &words[index..];
    let program = match rest.first() {
        Some(word) => Some(literal_program(word)?),
        None => None,
    };
    for (name, value) in &settings {
        let sources: Vec<&Vec<String>> = value.substituted.iter().collect();
        if program.is_some() && credential_routing_environment_name(name) {
            let own = OWN_CREDENTIALS.iter().any(|(known, owner)| {
                name == known
                    && program.as_deref() == Some(*owner)
                    && sources.len() == 1
                    && sources[0].first().map(String::as_str) == Some(*owner)
                    && sources[0].get(1).map(String::as_str) == Some("auth")
                    && sources[0].get(2).map(String::as_str) == Some("token")
            });
            if !own {
                return None;
            }
        } else if sources.iter().any(|inner| prints_a_credential(inner)) {
            return None;
        }
    }
    let Some(program) = program else {
        return Some(());
    };
    if rest
        .iter()
        .flat_map(|word| &word.substituted)
        .any(|inner| prints_a_credential(inner))
    {
        return None;
    }
    if !only_reads(&program, &rest[1..], captured) {
        return None;
    }
    read.programs.insert(program);
    read.commands.push(
        rest.iter()
            .map(|word| word.raw.as_str())
            .collect::<Vec<_>>()
            .join(" "),
    );
    Some(())
}

fn read_text(text: &str, depth: usize, read: &mut Uncertain) -> Option<()> {
    if depth > MAX_DEPTH {
        return None;
    }
    let mut reader = Reader {
        chars: text.chars().collect(),
        at: 0,
        inner: Vec::new(),
    };
    let tokens = reader.tokens()?;
    let mut words = Vec::new();
    let mut open = Vec::new();
    let mut tokens = tokens.into_iter();
    loop {
        match tokens.next() {
            Some(Token::Word(word)) => {
                if private_looking(&word.plain) {
                    return None;
                }
                words.push(word);
            }
            Some(Token::Redirect(output)) => {
                let Some(Token::Word(target)) = tokens.next() else {
                    return None;
                };
                // Where a write lands must be spelled in the text.
                let discarded = target.plain == "/dev/null"
                    || target.plain.chars().all(|value| value.is_ascii_digit());
                if output && (target.expands || !discarded) || private_looking(&target.plain) {
                    return None;
                }
                if target
                    .substituted
                    .iter()
                    .any(|inner| prints_a_credential(inner))
                {
                    return None;
                }
            }
            separator => {
                read_command(&words, read, &mut open, depth > 0)?;
                words.clear();
                if read.commands.len() > MAX_COMMANDS {
                    return None;
                }
                if separator.is_none() {
                    break;
                }
            }
        }
    }
    if !open.is_empty() {
        return None;
    }
    for inner in std::mem::take(&mut reader.inner) {
        read_text(&inner, depth + 1, read)?;
    }
    Some(())
}

/// The simple commands of a loop or a substitution this reader follows, or
/// `None` when the text is something else or must keep its refusal.
pub(super) fn uncertain_commands(text: &str) -> Option<Uncertain> {
    let looped = text
        .split(|character: char| !character.is_ascii_alphanumeric())
        .any(|word| matches!(word, "for" | "while" | "until"));
    if text.len() > MAX_TEXT || !(looped || text.contains("$(") || text.contains('`')) {
        return None;
    }
    // Bash evaluates a name read through `$((...))`, subscripts and all.
    if text.contains("$((") && super::substitution::arithmetic_reads_unbounded_text(text) {
        return None;
    }
    let mut read = Uncertain::default();
    read_text(text, 0, &mut read)?;
    (!read.commands.is_empty()).then_some(read)
}

#[cfg(test)]
#[path = "native_command_unmodeled_uncertain_tests.rs"]
mod tests;
