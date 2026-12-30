//! A note typed into a list, on Windows.
//!
//! `cd docs && cat > plan.md <<'EOF' ... EOF` runs in the workspace sandbox as
//! the steps the planner reads. The screens every sandboxed command passes
//! read the text a shell would get, where a note's lines look like steps of
//! their own. So the list is judged with each note as the empty file it
//! starts as, and what the note adds to that is judged here: its text, the
//! file it names and what that file holds already.
use super::contained_publish::{allowed, clean_evidence};
use crate::contained_entry::UNFINISHED_ENTRY_REASON;
use crate::pretool::planted_instructions::plants_hidden_instruction_up_to;
use crate::pretool::script_content::{fed, text_names_system_file, text_spells_destructive_git};
use crate::pretool::windows_workspace::{without_notes, Action, Chain, FileStep, Step};
use crate::pretool::workspace_contained::host_triggers::is_host_trigger;
use crate::pretool::workspace_contained::{entry, mark_contained, REASON};
use crate::pretool::{hook_neutering, literal_secrets, PathContext, ENTRY_REASON_TEXT};
use guard_contracts::PreToolResultV1;
use serde_json::Value;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// The largest file a note is added to without a review.
const MAX_HELD_BYTES: u64 = 1024 * 1024;

/// What a list with a note is held for when nothing else is wrong with it: a
/// text that no screen reads in full, or only that it writes a file.
const HELD_FOR_ITS_TEXT_OR_FILE: [&str; 2] = [
    "native_command_review_required",
    "native_command_redirect_write_review",
];

/// The list as a sandboxed run with its notes as steps, or `raw` unchanged
/// when any part would not pass on its own.
pub(crate) fn rejudge(
    raw: PreToolResultV1,
    payload: &Value,
    context: PathContext<'_>,
    (harness, event): (&str, &str),
    evaluate: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    if !cfg!(windows)
        || raw.minimum_action != "review"
        || !HELD_FOR_ITS_TEXT_OR_FILE.contains(&raw.reason_code.as_str())
        || raw.action.sensitive_target
        || !clean_evidence(&raw)
        || !entry::serves(context.guard_home, harness, event, payload)
    {
        return raw;
    }
    let Some(command) = super::extract_generic_signals(payload)
        .ok()
        .and_then(|signals| signals.command)
    else {
        return raw;
    };
    let Some(bare) = without_notes(&command) else {
        return raw;
    };
    let Some(chain) = entry::windows::launch_chain(context, &command) else {
        return raw;
    };
    if !adds_files_only(&chain)
        || text_keeps_review(&command, context)
        || completes_a_hidden_text(&chain)
    {
        return raw;
    }
    let judge = |text: &str| {
        let projected = super::payload_with_command(payload, &command, text);
        (projected != *payload).then(|| evaluate(&projected))
    };
    let unfinished = Cell::new(false);
    let sandboxed = |judged: &PreToolResultV1| {
        let sandboxed = judged.minimum_action == "sandbox-required" && judged.reason_code == REASON;
        if sandboxed && judged.reason == UNFINISHED_ENTRY_REASON {
            unfinished.set(true);
        }
        sandboxed
    };
    // A list that is harmless without its notes needs no sandbox of its own.
    // It says nothing about a project the session does not work in.
    let passes = |text: &str| {
        judge(text).is_some_and(|judged| {
            sandboxed(&judged) || allowed(&judged) && starts_at_the_root(&chain, context)
        })
    };
    let passed = match &bare.typed {
        // The reader lets only a data file stand before a typed program, so
        // the note adds no code to what the program loads.
        Some(typed) => {
            passes(&typed.before) && judge(&typed.program).is_some_and(|judged| sandboxed(&judged))
        }
        None => passes(&bare.list),
    };
    if !passed {
        return raw;
    }
    let mut result = raw;
    mark_contained(&mut result);
    // The words name the route: only the boxed reader takes a note as a step,
    // see `contained_expectation::workspace_chain`.
    result.reason = if unfinished.get() {
        UNFINISHED_ENTRY_REASON.into()
    } else {
        ENTRY_REASON_TEXT.into()
    };
    result
}

/// Whether every file the list writes is new or only added to, and none is
/// one that tools outside the sandbox act on. A move may take work to a name
/// a later step writes over, so a list that moves anything is not read here.
pub(super) fn adds_files_only(chain: &Chain) -> bool {
    chain
        .steps
        .iter()
        .enumerate()
        .all(|(at, step)| match &step.action {
            Action::Files(FileStep::Write { to, append, .. }) => {
                let before = &chain.steps[..at];
                let adds = if *append {
                    // What a copy brings along is not read.
                    !before.iter().any(|step| copied(step, to))
                } else {
                    is_new(to) && !before.iter().any(|step| made(step, to))
                };
                adds && spelled_below(to, &chain.root).is_some_and(|name| !is_host_trigger(&name))
            }
            Action::Files(FileStep::Move { .. }) => false,
            _ => true,
        })
}

/// Whether `step` copies something to `path`, or a folder that may hold it.
fn copied(step: &Step, path: &Path) -> bool {
    matches!(step.action, Action::Files(FileStep::Copy { .. })) && made(step, path)
}

/// Whether `step` puts something at `path`, or a copy that may hold it.
fn made(step: &Step, path: &Path) -> bool {
    let made = match &step.action {
        Action::Files(FileStep::Write { to, .. } | FileStep::Copy { to, .. }) => {
            std::slice::from_ref(to)
        }
        Action::Files(FileStep::Touch { paths }) => paths.as_slice(),
        _ => return false,
    };
    // Names that differ only in case are one file on Windows.
    let folded = |path: &Path| PathBuf::from(path.to_string_lossy().to_lowercase());
    let path = folded(path);
    made.iter().any(|made| path.starts_with(folded(made)))
}

/// Whether nothing has this name. A name that cannot be looked up may be taken.
fn is_new(path: &Path) -> bool {
    path.symlink_metadata()
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

/// `path` below `root` with `/` between its parts, on every platform.
fn spelled_below(path: &Path, root: &Path) -> Option<String> {
    let parts = path.strip_prefix(root).ok()?.components();
    let parts: Option<Vec<&str>> = parts
        .map(|part| match part {
            Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect();
    parts.map(|parts| parts.join("/"))
}

/// The screens any text written in the sandbox passes on the other hosts. The
/// one for a printed Social Security number reads a lone `echo`, not a note.
fn text_keeps_review(command: &str, context: PathContext<'_>) -> bool {
    fed::text_needs_withheld(command, context)
        || text_names_system_file(command, context)
        || text_spells_destructive_git(command, context)
        || literal_secrets::holds_literal_secret(command)
        || holds_a_hidden_text(command)
        || hook_neutering::neuters_git_hooks(command)
}

/// A note is read back into later sessions, as a file a tool writes is.
fn holds_a_hidden_text(text: &str) -> bool {
    plants_hidden_instruction_up_to(text, text.len())
}

/// Whether what the list adds makes a hidden text whole: in one file with what
/// it holds already, or over all the notes in turn. A file that held one
/// before the list is no reason to ask about a line added to it.
pub(super) fn completes_a_hidden_text(chain: &Chain) -> bool {
    let mut whole = String::new();
    let mut files: BTreeMap<String, (String, String)> = BTreeMap::new();
    for step in &chain.steps {
        if let Action::Files(FileStep::Write { to, text, append }) = &step.action {
            whole.push_str(text);
            // Names that differ only in case are one file on Windows.
            let name = to.to_string_lossy().to_lowercase();
            if !files.contains_key(&name) {
                let held = if *append {
                    held_already(to)
                } else {
                    Some(String::new())
                };
                let Some(held) = held else {
                    return true;
                };
                files.insert(name.clone(), (held, String::new()));
            }
            if let Some((_, added)) = files.get_mut(&name) {
                added.push_str(text);
            }
        }
    }
    holds_a_hidden_text(&whole)
        || files.values().any(|(held, added)| {
            holds_a_hidden_text(added)
                || !holds_a_hidden_text(held) && holds_a_hidden_text(&format!("{held}{added}"))
        })
}

/// What the file at `path` holds, nothing when there is none, or `None` when
/// it cannot be read in full.
fn held_already(path: &Path) -> Option<String> {
    if is_new(path) {
        return Some(String::new());
    }
    let about = path.symlink_metadata().ok()?;
    if !about.is_file() || about.len() > MAX_HELD_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_HELD_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= MAX_HELD_BYTES).then(|| String::from_utf8_lossy(&bytes).into_owned())
}

fn starts_at_the_root(chain: &Chain, context: PathContext<'_>) -> bool {
    let real = |path: &Path| path.canonicalize().ok();
    context
        .cwd
        .and_then(|cwd| real(Path::new(cwd)))
        .is_some_and(|cwd| real(&chain.root) == Some(cwd))
}

#[cfg(test)]
#[path = "windows_note_steps_tests.rs"]
mod tests;
