//! A script or program below the home folder, spelled in full.
//!
//! `python3 ~/.agents/skills/notes/scripts/check.py` and the same command with
//! the path written out are one command. The sandbox gives a run its own empty
//! HOME, so a shell in there would look for `~` in the wrong place, and only
//! the full spelling can run in it. The hook judges that spelling and the
//! launch runs it: one more step of the projection both already share.
//!
//! The rewrite says nothing about the script. Which files a run may start, and
//! what they may hold, is decided about the full path as if it had been typed.

use super::simple_commands::{commands_and_redirects, Simple, Word};

/// Interpreters whose first operand is the script they run.
const SHELLS: &[&str] = &["bash", "dash", "ksh", "node", "nodejs", "sh", "zsh"];

/// Commands that can change HOME, or run text this reader has not seen.
const UNSETTLED: &[&str] = &[".", "builtin", "command", "eval", "source", "trap"];

/// Commands that set the names their operands spell.
const SETTERS: &[&str] = &[
    "declare", "export", "local", "read", "readonly", "typeset", "unset",
];

/// `command` with every home path in it written out, when it runs a script or
/// a program below `home`. `None` when it runs none, and when any part of the
/// text could read HOME differently or cannot be written out as a plain word.
pub(in crate::pretool) fn in_full(command: &str, home: &str) -> Option<String> {
    if !cfg!(unix) || !home.starts_with('/') || !home.chars().all(plain) || !names_home(command) {
        return None;
    }
    let (commands, redirects) = commands_and_redirects(command)?;
    if commands.iter().any(|simple| unsettled(simple, command))
        || !commands
            .iter()
            .any(|simple| runs_from_home(simple, command))
    {
        return None;
    }
    let mut found: Vec<&Word> = commands
        .iter()
        .flat_map(|simple| simple.words.iter())
        .chain(redirects.iter().map(|redirect| &redirect.target))
        .filter(|word| below_home(&command[word.start..word.end]).is_some())
        .collect();
    found.sort_by_key(|word| word.start);
    found.dedup_by_key(|word| word.start);
    let mut full = String::with_capacity(command.len() + found.len() * home.len());
    let mut at = 0;
    for word in found {
        full.push_str(command.get(at..word.start)?);
        full.push_str(home.trim_end_matches('/'));
        full.push('/');
        full.push_str(below_home(&command[word.start..word.end])?);
        at = word.end;
    }
    full.push_str(&command[at..]);
    // A home path left over would name a folder of the sandbox's own.
    (!names_home(&full)).then_some(full)
}

/// Whether `text` mentions the home folder anywhere, in quotes or not.
fn names_home(text: &str) -> bool {
    text.contains('~') || text.contains("HOME")
}

/// A character every shell reads as itself.
fn plain(character: char) -> bool {
    character.is_ascii_alphanumeric() || "_./@+-".contains(character)
}

/// What follows the home folder in a word that starts with it and is plain
/// from there on. A quoted `~` is a folder of that name, so only the variable
/// may stand in double quotes.
fn below_home(word: &str) -> Option<&str> {
    let unquoted = word
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'));
    let rest = match unquoted {
        Some(inner) => after_variable(inner)?,
        None => word.strip_prefix("~/").or_else(|| after_variable(word))?,
    };
    let named = !rest.is_empty()
        && rest.chars().all(plain)
        && rest.split('/').all(|part| !matches!(part, "." | ".."));
    named.then_some(rest)
}

fn after_variable(word: &str) -> Option<&str> {
    word.strip_prefix("$HOME/")
        .or_else(|| word.strip_prefix("${HOME}/"))
}

/// Whether this command starts a program below the home folder, or names an
/// interpreter whose first operand is a script there. The interpreter may
/// follow settings or a runner such as `timeout 30`.
fn runs_from_home(simple: &Simple, text: &str) -> bool {
    let words: Vec<&str> = simple
        .words
        .iter()
        .map(|word| &text[word.start..word.end])
        .collect();
    words.first().is_some_and(|word| below_home(word).is_some())
        || (0..words.len()).any(|at| {
            interpreter(words[at])
                && words[at + 1..]
                    .iter()
                    .find(|word| !word.starts_with('-'))
                    .is_some_and(|script| below_home(script).is_some())
        })
}

fn interpreter(word: &str) -> bool {
    let name = word.rsplit('/').next().unwrap_or(word);
    let python = name
        .strip_prefix("python")
        .is_some_and(|version| version.chars().all(|c| c.is_ascii_digit() || c == '.'));
    python || SHELLS.contains(&name)
}

/// Whether this command may change HOME without naming it.
fn unsettled(simple: &Simple, text: &str) -> bool {
    let mut words = simple.words.iter().map(|word| &text[word.start..word.end]);
    let Some(program) = words.next() else {
        return false;
    };
    UNSETTLED.contains(&program)
        || (SETTERS.contains(&program)
            && words.any(|word| word.trim_start_matches(['"', '\'']).starts_with(['$', '`'])))
}

#[cfg(test)]
#[path = "home_script_spelling_tests.rs"]
mod tests;
