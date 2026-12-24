//! Writes to the files host tools act on without being asked.
//!
//! `.gitattributes` names the filter, diff and merge drivers the developer's
//! own Git runs on the next checkout, and editor folders such as `.vscode`
//! hold tasks the editor starts. The sandbox denies these writes, but that is
//! a second wall: a command that spells one keeps Guard's own review, which a
//! person can approve, instead of a run that can only fail.
//!
//! Only writes the text shows are read here: a redirection's target, and the
//! operands of a program that writes the files it is given. A command that
//! reads such a file, or stages it with `git add`, is not one.

use crate::host_trigger_catalog::{workspace_directories, workspace_files};
use crate::{CanonicalCommandV1, CommandSegmentV1};

/// Programs that write, replace or remove every file they are given.
const WRITES_OPERANDS: &[&str] = &[
    "tee", "touch", "truncate", "rm", "unlink", "shred", "mv", "ed", "ex", "patch",
];
/// Programs that write only their last operand, or the one `-t` names.
const WRITES_DESTINATION: &[&str] = &["cp", "install", "ln", "rsync"];

/// Whether `path` is a host-trigger file or lies in a host-trigger folder.
/// Names are compared without case, since a file system may ignore it. An
/// unreadable catalog answers yes, as the box profile refuses to start then.
pub(in crate::pretool) fn is_host_trigger(path: &str) -> bool {
    let (Some(files), Some(directories)) = (workspace_files(), workspace_directories()) else {
        return true;
    };
    let named =
        |part: &str, names: &[&str]| names.iter().any(|name| part.eq_ignore_ascii_case(name));
    let unquoted: String = path
        .chars()
        .filter(|character| !matches!(character, '\'' | '"' | '\\'))
        .collect();
    let parts: Vec<&str> = unquoted
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    parts.last().is_some_and(|last| named(last, &files))
        || parts.iter().any(|part| named(part, &directories))
}

/// Whether a segment hands a host-trigger path to a program that writes it.
pub(super) fn segment_writes(segment: &CommandSegmentV1) -> bool {
    let Some(name) = segment
        .executable
        .as_deref()
        .map(super::super::executable_basename)
    else {
        return false;
    };
    let arguments = &segment.arguments;
    let operands = || {
        arguments
            .iter()
            .filter(|argument| !argument.starts_with('-'))
    };
    match name {
        _ if WRITES_OPERANDS.contains(&name) => operands().any(|operand| is_host_trigger(operand)),
        _ if WRITES_DESTINATION.contains(&name) => {
            let operands: Vec<&String> = operands().collect();
            let Some((destination, sources)) = operands.split_last() else {
                return false;
            };
            // A file copied into a folder keeps its own name there, so
            // `cp template/.gitattributes .` writes one as well.
            is_host_trigger(destination)
                || (names_a_folder(destination)
                    && sources
                        .iter()
                        .any(|source| is_host_trigger(last_part(source))))
                || arguments.iter().any(|argument| {
                    argument
                        .strip_prefix("--target-directory=")
                        .or_else(|| argument.strip_prefix("-t"))
                        .is_some_and(is_host_trigger)
                })
        }
        "sed" | "gsed" | "perl" => {
            edits_in_place(arguments) && operands().any(|operand| is_host_trigger(operand))
        }
        "dd" => arguments
            .iter()
            .any(|argument| argument.strip_prefix("of=").is_some_and(is_host_trigger)),
        _ => false,
    }
}

/// Whether the spelling alone says the path is a folder.
fn names_a_folder(path: &str) -> bool {
    path.ends_with('/') || matches!(last_part(path), "." | "..")
}

fn last_part(path: &str) -> &str {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(path)
}

/// `-i`, `-i.bak`, `-pi`, `-ni` or `--in-place`.
fn edits_in_place(arguments: &[String]) -> bool {
    arguments.iter().any(|argument| {
        argument.starts_with("--in-place")
            || argument.strip_prefix('-').is_some_and(|flags| {
                !flags.starts_with('-')
                    && flags
                        .chars()
                        .take_while(char::is_ascii_alphabetic)
                        .any(|flag| flag == 'i')
            })
    })
}

/// Whether the command writes a host-trigger file by a redirection its text
/// spells or by a program it runs. `text` is the command as issued.
pub(super) fn writes(model: &CanonicalCommandV1, text: &str) -> bool {
    model.segments.iter().any(segment_writes)
        || redirect_targets(text).any(is_host_trigger)
        || redirect_targets(&model.normalized_text).any(is_host_trigger)
}

/// The word after each `>`, `>>` or `>|`. Quoting is not followed, so a `>`
/// inside a quoted word is read as a redirection too; the answer can only
/// keep a review.
fn redirect_targets(text: &str) -> impl Iterator<Item = &str> {
    text.match_indices('>').map(|(index, _)| {
        let rest = text[index + 1..].trim_start_matches(['>', '|', '!', '&', ' ', '\t']);
        let end = rest
            .find(|character: char| {
                character.is_whitespace()
                    || matches!(character, ';' | '|' | '&' | '<' | '>' | '(' | ')')
            })
            .unwrap_or(rest.len());
        &rest[..end]
    })
}

#[cfg(all(test, unix))]
#[path = "workspace_contained_host_triggers_tests.rs"]
mod tests;
