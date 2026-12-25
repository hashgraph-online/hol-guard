//! A redirect whose file name is quoted, read as the name the shell opens.
//!
//! `make check > "notes.txt"` and `make check > notes.txt` write one file,
//! but the redirect readers follow only a bare name. The quoted spelling
//! asked for approval where the bare one ran, and a name that needs its
//! quotes, `> "my notes.txt"`, was refused with no approval to give.
//!
//! A name that needs no quotes is written bare and the text judged in full.
//! A name with a blank or another character the readers do not follow is
//! judged with an underscore in its place, wherever the command names the
//! file, and is never answered with less than a review.

use super::chain_literals::launch::{launches_as_judged, reviewed};
use crate::pretool::simple_commands::{commands_and_redirects, Word};
use crate::shell_structure::extract_heredocs;
use guard_contracts::PreToolResultV1;
use serde_json::Value;
use std::io::ErrorKind;
use std::path::PathBuf;

/// Programs that only read a file they are given, or print their operands.
const READERS: &[&str] = &[
    "cat", "cut", "echo", "egrep", "fgrep", "grep", "head", "jq", "ls", "nl", "printf", "sort",
    "tail", "tr", "uniq", "wc",
];

/// As many folders as a command's `cd` steps can lead to and still be read.
const MAX_FOLDERS: usize = 64;

/// As many bytes as the scan of the commands reads.
const MAX_COMMAND_BYTES: usize = 8192;

struct Restated {
    text: String,
    /// The names that `text` spells with a stand-in.
    renamed: Vec<String>,
    /// The folder each `cd` enters, or `None` when one is not plain text.
    entered: Option<Vec<String>>,
}

impl Restated {
    /// Whether every name in `text` is the one the shell opens.
    fn exact(&self) -> bool {
        self.renamed.is_empty()
    }

    /// Whether a renamed file is a link, or could be one. The stand-in says
    /// nothing about where a link leads, so such a name is not judged by it.
    fn opens_a_link(&self, cwd: Option<&str>) -> bool {
        if self.exact() {
            return false;
        }
        let (Some(cwd), Some(entered)) = (cwd, &self.entered) else {
            return true;
        };
        let mut folders = vec![PathBuf::from(cwd)];
        for folder in entered {
            for at in 0..folders.len() {
                let next = folders[at].join(folder);
                if !folders.contains(&next) {
                    folders.push(next);
                }
            }
            if folders.len() > MAX_FOLDERS {
                return true;
            }
        }
        let is_a_link = |path: PathBuf| match path.symlink_metadata() {
            Ok(found) => found.is_symlink(),
            Err(error) => !matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory),
        };
        self.renamed
            .iter()
            .any(|name| folders.iter().any(|folder| is_a_link(folder.join(name))))
    }
}

/// Replace a verdict that asks, or that only says the text could not be
/// evaluated, with the verdict for the bare spelling. A sandbox verdict
/// stands only when the launcher, which rebuilds its shape from the raw text,
/// would run it.
pub(super) fn rejudge(
    raw: PreToolResultV1,
    payload: &Value,
    context: super::super::PathContext<'_>,
    judge: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    let failed = raw.reason_code == "native_command_extension_evaluation_failed";
    if !failed && raw.minimum_action != "review" {
        return raw;
    }
    // The `command` of an `apply_patch` call holds a patch, not shell text.
    let Some(command) = super::extract_generic_signals(payload)
        .ok()
        .filter(|signals| signals.tool_name.as_deref() != Some("apply_patch"))
        .and_then(|signals| signals.command)
    else {
        return raw;
    };
    let Some(restated) = bare_targets(&command) else {
        return raw;
    };
    if !failed && !restated.exact() || restated.opens_a_link(context.cwd) {
        return raw;
    }
    let mut bare = super::payload_with_command(payload, &command, &restated.text);
    if bare == *payload {
        return raw;
    }
    let mut judged = judge(&bare);
    let unlaunchable = |judged: &PreToolResultV1| {
        judged.minimum_action == "sandbox-required"
            && !(restated.exact() && launches_as_judged(judged, &command, context))
    };
    if unlaunchable(&judged) {
        if let Some(fields) = bare.as_object_mut() {
            fields.insert(
                crate::contained_entry::UNREACHABLE_FIELD.into(),
                true.into(),
            );
        }
        judged = judge(&bare);
        if unlaunchable(&judged) {
            // The bare spelling would run boxed as ordinary workspace work.
            // The quoted one cannot, so where it had no approval to give, it
            // now asks. Work a rule sends to a box of its own keeps its
            // refusal.
            let workspace = judged.reason_code == "native_workspace_containment_required";
            return if failed && workspace {
                reviewed(judged)
            } else {
                raw
            };
        }
    }
    // An approval already on offer is not taken away by a reading that failed.
    if !failed && judged.reason_code == "native_command_extension_evaluation_failed" {
        return raw;
    }
    if !restated.exact() && matches!(judged.minimum_action.as_str(), "allow" | "warn") {
        return reviewed(judged);
    }
    judged
}

/// `text` with each quoted redirect target written bare, or `None` when it
/// has none or one of them is not plain text.
fn bare_targets(text: &str) -> Option<Restated> {
    if text.len() > MAX_COMMAND_BYTES
        || !text.contains(['<', '>'])
        || !text.contains(['"', '\'', '\\'])
    {
        return None;
    }
    let (outside, fed) = without_heredocs(text)?;
    let (commands, redirects) = commands_and_redirects(&outside)?;
    let written = |word: &Word| &text[word.start..word.end];
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    let mut renamed: Vec<(String, String)> = Vec::new();
    for redirect in &redirects {
        let word = written(&redirect.target);
        if !word.contains(['"', '\'', '\\']) {
            continue;
        }
        if redirect.copies {
            return None;
        }
        let name = plain_text(word)?;
        if bare(&name) {
            edits.push((redirect.target.start, redirect.target.end, name));
            continue;
        }
        let stand_in = stand_in(&name)?;
        // What a program does with the file is judged by its name alone.
        let reads_data = redirect
            .program
            .as_ref()
            .is_some_and(|program| READERS.contains(&written(program)));
        if unquoted(text).contains(last_part(&stand_in)) || redirect.input && !reads_data {
            return None;
        }
        edits.push((redirect.target.start, redirect.target.end, stand_in.clone()));
        if !renamed.iter().any(|(known, _)| *known == name) {
            // Two names must not meet in one stand-in.
            if renamed.iter().any(|(_, used)| *used == stand_in) {
                return None;
            }
            renamed.push((name, stand_in));
        }
    }
    if edits.is_empty() || names_one(&fed, &renamed) {
        return None;
    }
    for command in &commands {
        let reader = READERS.contains(&written(&command.words[0]));
        for word in &command.words {
            let plain = plain_text(written(word));
            if let Some((_, stand_in)) = renamed
                .iter()
                .find(|(name, _)| reader && plain.as_ref() == Some(name))
            {
                edits.push((word.start, word.end, stand_in.clone()));
            } else if !reader && names_one(written(word), &renamed) {
                return None;
            }
        }
    }
    // `CDPATH` sends a relative `cd` to a folder this text does not name.
    let searches = text.to_ascii_lowercase().contains("cdpath");
    let mut entered = (!searches).then(Vec::new);
    let mut last_step = 0;
    for command in &commands {
        let spelled = command.words.iter().map(written);
        let mut spelled = spelled.skip_while(|word| sets_a_name(word));
        // `FLAG=1` on its own runs nothing.
        let Some(program) = spelled.next() else {
            continue;
        };
        // A path runs a program of its own, never `cd`.
        let program = plain_text(program).or_else(|| is_a_path(program).then(String::new));
        let mut words = spelled.map(plain_text);
        match program.as_deref() {
            Some("echo" | "printf") => {}
            Some("cd" | "pushd") => {
                last_step = command.words[0].start;
                let folder = words.next().flatten();
                match (&mut entered, folder.filter(|name| !name.starts_with('-'))) {
                    (Some(entered), Some(folder)) => entered.push(folder),
                    _ => entered = None,
                }
            }
            // A program only the shell knows may be `cd`, and so may a word
            // behind `command`, a setting or `!`.
            None | Some("eval" | "source" | "." | "alias" | "trap") => entered = None,
            Some(_) if words.any(|word| matches!(word.as_deref(), Some("cd" | "pushd"))) => {
                entered = None;
            }
            Some(_) => {}
        }
    }
    // A relative step that runs again enters a folder below the last one.
    if may_repeat(&outside, last_step)
        && entered
            .as_ref()
            .is_some_and(|entered| entered.iter().any(|folder| !folder.starts_with('/')))
    {
        entered = None;
    }
    edits.sort_by_key(|edit| edit.0);
    let (mut bare_text, mut at) = (String::with_capacity(text.len()), 0);
    for (start, end, name) in edits {
        // A target inside a word that is itself rewritten cannot be kept.
        bare_text.push_str(text.get(at..start)?);
        bare_text.push_str(&name);
        at = end;
    }
    bare_text.push_str(&text[at..]);
    Some(Restated {
        text: bare_text,
        renamed: renamed.into_iter().map(|(name, _)| name).collect(),
        entered,
    })
}

/// Whether a loop that opens before byte `last_step`, or a function or an
/// alias anywhere, may run a folder step of `text` twice. The command reader
/// drops these words, so the text itself is searched.
fn may_repeat(text: &str, last_step: usize) -> bool {
    let named = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let names = |text: &str, wanted: &[&str]| {
        let joined = without_quoted_words(&text.replace("\\\n", ""));
        joined
            .split(|c| !named(c))
            .any(|word| wanted.contains(&word))
    };
    let loops = ["for", "foreach", "while", "until", "select", "repeat"];
    // A loop that opens after the last step holds none.
    text.get(..last_step)
        .is_none_or(|before| names(before, &loops))
        || names(text, &["function", "alias"])
        || text.split_whitespace().collect::<String>().contains("()")
}

/// `text` with what it quotes blanked, since a quoted `for` opens no loop.
/// A substitution runs even between quotes, so a text with one is kept whole.
fn without_quoted_words(text: &str) -> String {
    if text.contains("$(") || text.contains(['`', '\\']) {
        return text.to_owned();
    }
    let mut quote = None;
    text.chars()
        .map(|value| match quote {
            Some(open) => {
                if value == open {
                    quote = None;
                }
                ' '
            }
            None if matches!(value, '"' | '\'') => {
                quote = Some(value);
                '_'
            }
            None => value,
        })
        .collect()
}

/// `text` with each heredoc blanked byte for byte, so offsets still hold, and
/// what the heredocs held; `None` when one of them never closes, or when a
/// line of an unquoted one ends in a backslash and so takes in the next line,
/// which can be the one that closes it.
fn without_heredocs(text: &str) -> Option<(String, String)> {
    if !text.contains("<<") {
        return Some((text.to_owned(), String::new()));
    }
    let heredocs = extract_heredocs(text);
    let length = text.chars().count();
    if heredocs.iter().any(|heredoc| {
        heredoc.body_end >= length || !heredoc.quoted && heredoc.body.contains("\\\n")
    }) {
        return None;
    }
    let mut outside = String::with_capacity(text.len());
    let mut fed = String::new();
    for (index, value) in text.chars().enumerate() {
        let held = heredocs.iter().any(|heredoc| {
            (heredoc.operator_start..heredoc.declaration_end).contains(&index)
                || (heredoc.body_start..heredoc.end).contains(&index)
        });
        if !held || value == '\n' {
            outside.push(value);
        } else {
            outside.extend(std::iter::repeat_n(' ', value.len_utf8()));
        }
        if held {
            fed.push(value);
        }
    }
    Some((outside, fed))
}

/// Whether `word` holds the last part of a renamed path, however it is quoted.
fn names_one(word: &str, renamed: &[(String, String)]) -> bool {
    let word = unquoted(word);
    renamed
        .iter()
        .any(|(name, _)| word.contains(&unquoted(last_part(name))))
}

/// `text` without the characters that quote. A name that holds one itself has
/// to lose it too before the two are compared.
fn unquoted(text: &str) -> String {
    text.replace(['"', '\'', '\\'], "")
}

fn last_part(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The text a word stands for, or `None` when the shell would expand it or
/// it holds a control character.
fn plain_text(word: &str) -> Option<String> {
    let mut plain = String::with_capacity(word.len());
    let mut quote = None;
    let mut characters = word.chars();
    while let Some(value) = characters.next() {
        match (quote, value) {
            (Some(open), _) if value == open => quote = None,
            (Some('\''), _) => plain.push(value),
            (_, '$' | '`') => return None,
            (Some(_), '\\') => {
                let next = characters.next()?;
                if !matches!(next, '"' | '\\' | '$' | '`') {
                    plain.push('\\');
                }
                plain.push(next);
            }
            (None, '\\') => plain.push(characters.next()?),
            (None, '"' | '\'') => quote = Some(value),
            (None, '~' | '*' | '?' | '[' | ']' | '{' | '}' | '=' | '^' | '#' | '!') => {
                return None;
            }
            _ => plain.push(value),
        }
    }
    (quote.is_none() && !plain.chars().any(char::is_control)).then_some(plain)
}

/// Whether `word`, in front of a program, is a setting such as `LC_ALL=C`.
fn sets_a_name(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.starts_with(|first: char| first.is_ascii_digit())
            && !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

fn is_a_path(word: &str) -> bool {
    word.contains('/') && !word.contains(['$', '`'])
}

/// Whether the shell opens `name` exactly as written without quotes.
fn bare(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(['-', '~', '='])
        && !name.bytes().all(|value| value.is_ascii_digit())
        && name
            .chars()
            .all(|value| value.is_ascii_alphanumeric() || "._-/+@%,=:".contains(value))
}

/// `name` with an underscore for each character in its last part that needs
/// quotes. Folders keep their own names, because rules know some that hold a
/// blank, and so does anything named for Guard.
fn stand_in(name: &str) -> Option<String> {
    let (folder, file) = name.rsplit_once('/').map_or(("", name), |(folder, _)| {
        (&name[..=folder.len()], &name[folder.len() + 1..])
    });
    if file.to_lowercase().contains("guard")
        || file.starts_with('.')
        || !file
            .chars()
            .all(|value| value.is_alphanumeric() || " ._-+@%,=:()&'".contains(value))
    {
        return None;
    }
    let file: String = file
        .chars()
        .map(|value| {
            if value.is_ascii_alphanumeric() || "._-+@%,=:".contains(value) {
                value
            } else {
                '_'
            }
        })
        .collect();
    let stand_in = format!("{folder}{file}");
    bare(&stand_in).then_some(stand_in)
}

#[cfg(test)]
#[path = "quoted_targets_tests.rs"]
mod tests;
