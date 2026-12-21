//! Names the files a Codex prompt asks for that do not exist yet. Shown a
//! note that says to write with apply_patch, Codex models often added a new
//! file the prompt placed in a folder (`brand/tagline_options.md`) at the top
//! of the project instead, dropping the folder; without a note they wrote it
//! with the shell and kept the folder.
use super::{add_context, context_len, prompt_cwd, prompt_text};
use crate::context_assistance_prompt_words::{named, MAX_NAMED};
use guard_contracts::GuardHookEnvelopeV2;
use serde_json::Value;
use std::io::ErrorKind;
use std::path::Path;

/// More new files than this and the prompt is a plan, not a request for a few
/// files; the line would only grow the note.
const MAX_NEW: usize = 3;

/// Adds the line to a Codex note Guard added to this prompt.
pub(super) fn name_new_files(
    response: &mut Value,
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    before: usize,
) {
    if harness != "codex" || context_len(response) <= before {
        return;
    }
    let (Some(prompt), Some(cwd)) = (prompt_text(&envelope.raw_payload), prompt_cwd(envelope))
    else {
        return;
    };
    if let Some(line) = line_for(prompt, Path::new(cwd)) {
        add_context(response, &line);
    }
}

/// The line for the files `prompt` names inside a folder that are not under
/// `cwd` yet, or `None` when there are none or too many. `named` stops at
/// [`MAX_NAMED`] names, so a prompt that reaches it may hold more paths than
/// were read and gets no line. The wording leaves whether to create a file to
/// the request: a read-only question about a missing path gets no instruction
/// to write it.
fn line_for(prompt: &str, cwd: &Path) -> Option<String> {
    let names = named(prompt);
    if names.len() >= MAX_NAMED {
        return None;
    }
    let fresh: Vec<String> = (names.into_iter())
        .filter(|name| in_folder(name) && typed_relative(prompt, name))
        .filter(|name| {
            // Only a path confirmed missing is new; a folder Guard cannot
            // read may hold the file already.
            matches!(cwd.join(name).symlink_metadata(), Err(error) if error.kind() == ErrorKind::NotFound)
        })
        .collect();
    if fresh.is_empty() || fresh.len() > MAX_NEW {
        return None;
    }
    let list = (fresh.iter().map(|name| format!("`{name}`")))
        .collect::<Vec<_>>()
        .join(", ");
    let (it, path) = if fresh.len() == 1 {
        ("it", "that path")
    } else {
        ("them", "those paths")
    };
    Some(format!(
        "Not in the project yet: {list}. If you create {it}, use exactly {path}, folders included."
    ))
}

/// A relative path with at least one folder that stays inside the working
/// folder: no drive, home, `.` or `..` part.
fn in_folder(name: &str) -> bool {
    name.contains('/')
        && !name.starts_with(['/', '~'])
        && !name.contains([':', '\\'])
        && name
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// Whether `prompt` writes `name` as a whole path somewhere: not as the tail
/// of an absolute or home path (`named` trims the `/` of `/tmp/out/notes.md`),
/// not inside a longer word (`a/b.md` within `xa/b.md`), and not as the end
/// of a quoted path with a space in it, which `named` splits:
/// `"brand assets/notes.md"` must not become `assets/notes.md`. A sentence's
/// `.` or `:` right after the path ends it.
fn typed_relative(prompt: &str, name: &str) -> bool {
    (prompt.match_indices(name)).any(|(at, _)| {
        let end = at + name.len();
        let mut after = prompt[end..].chars();
        let next = after.next();
        let ends_sentence =
            matches!(next, Some('.' | ':')) && after.next().is_none_or(char::is_whitespace);
        !split_quote(prompt, at)
            && !prompt[..at].chars().next_back().is_some_and(continues_path)
            && (ends_sentence || !next.is_some_and(continues_path))
    })
}

/// Whether the match at `at` is a piece of a quoted path that holds a space:
/// it follows whitespace inside a quoted span. Quotes pair left to right, and
/// a quote opens a span only at the start of a word, so an apostrophe
/// (`Let's`) or an inch mark (`5"`) opens nothing. A span may cross lines; a
/// quote that never closes opens no span.
fn split_quote(prompt: &str, at: usize) -> bool {
    if !prompt[..at]
        .chars()
        .next_back()
        .is_some_and(char::is_whitespace)
    {
        return false;
    }
    let mut open: Option<(char, usize)> = None;
    let mut previous = None;
    for (i, c) in prompt.char_indices() {
        match open {
            Some((quote, start)) if c == quote => {
                if start < at && at < i {
                    return true;
                }
                open = None;
            }
            None if matches!(c, '"' | '`' | '\'')
                && previous.is_none_or(|p: char| p.is_whitespace() || matches!(p, '(' | '[')) =>
            {
                open = Some((c, i));
            }
            _ => {}
        }
        previous = Some(c);
    }
    false
}

/// A character that can sit inside a path, so a match beside it is part of a
/// longer one.
fn continues_path(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '/' | '\\' | '~' | '.' | ':' | '_' | '-')
}

#[cfg(test)]
#[path = "context_assistance_prompt_new_files_tests.rs"]
mod tests;
