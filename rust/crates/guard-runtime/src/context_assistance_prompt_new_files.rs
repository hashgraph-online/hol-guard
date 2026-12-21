//! Names the files a Codex prompt asks for that do not exist yet. Shown a
//! note that says to write with apply_patch, Codex models often added a new
//! file the prompt placed in a folder (`brand/tagline_options.md`) at the top
//! of the project instead, dropping the folder; without a note they wrote it
//! with the shell and kept the folder.
use super::{add_context, context_len, prompt_cwd, prompt_text};
use crate::context_assistance_prompt_words::named;
use guard_contracts::GuardHookEnvelopeV2;
use serde_json::Value;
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
/// `cwd` yet, or `None` when there are none or too many.
fn line_for(prompt: &str, cwd: &Path) -> Option<String> {
    let fresh: Vec<String> = (named(prompt).into_iter())
        .filter(|name| in_folder(name) && typed_relative(prompt, name))
        .filter(|name| cwd.join(name).symlink_metadata().is_err())
        .collect();
    if fresh.is_empty() || fresh.len() > MAX_NEW {
        return None;
    }
    let list = (fresh.iter().map(|name| format!("`{name}`")))
        .collect::<Vec<_>>()
        .join(", ");
    let (what, it) = if fresh.len() == 1 {
        ("New file", "it")
    } else {
        ("New files", "each")
    };
    Some(format!(
        "{what} this request asks for: {list}. Add {it} at exactly that path, folders included."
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

/// Whether `prompt` writes `name` as it is somewhere, not as the tail of an
/// absolute or home path (`named` trims the `/` of `/tmp/out/notes.md`) and
/// not as the end of a quoted path with a space in it, which `named` splits:
/// `"brand assets/notes.md"` must not become `assets/notes.md`.
fn typed_relative(prompt: &str, name: &str) -> bool {
    (prompt.match_indices(name)).any(|(at, _)| {
        let before = &prompt[..at];
        let split_quote = before.chars().next_back().is_some_and(char::is_whitespace)
            && ['"', '`']
                .iter()
                .any(|quote| before.matches(*quote).count() % 2 == 1);
        !split_quote
            && !(before.chars().next_back())
                .is_some_and(|c| matches!(c, '/' | '\\' | '~' | '.' | ':'))
    })
}

#[cfg(test)]
#[path = "context_assistance_prompt_new_files_tests.rs"]
mod tests;
