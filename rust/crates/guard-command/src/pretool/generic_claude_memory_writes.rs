//! Claude Code keeps a memory for each project as Markdown notes:
//! `~/.claude/projects/<project>/memory/` holds a `MEMORY.md` index and one
//! note per fact, and Claude reads them back at the start of later sessions
//! in that project. The folder sits inside Claude's home, so every note was
//! held as a persistence change, and because each note has a new name a
//! saved approval never covered the next one.
//!
//! This proof admits a Claude Code `Write`, `Edit` or `MultiEdit` of one
//! Markdown note directly in that memory folder, and only for the project
//! the session itself belongs to: the folder Claude files this session's
//! transcript in, or the one named after the session's workspace. The
//! memory folder must already be a real folder at its canonical path, and an
//! existing note must be a regular file with one link and no execute bit.
//!
//! The note's text is still screened after this proof, as any allowed write
//! is: a note that holds a live-looking credential, or that plants an
//! instruction for a later session to override a safety rule, keeps the
//! review. Another project's memory, any other file below `~/.claude`, a
//! note in a subfolder, and the same write from any other harness keep the
//! ordinary review path.

use super::cursor_compaction_writes::note_target;
use super::cursor_project_reads::{canonical, workspace_slugs};
use super::extract::GenericSignals;
use super::result::{generic_action, generic_result};
use guard_contracts::{PreToolActionTypeV1, PreToolOperationV1, PreToolResultV1};
use serde_json::Value;
use std::path::{Component, Path};

pub(super) fn evaluate(
    harness: &str,
    event: &str,
    payload: &Value,
    signals: &GenericSignals,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> Option<PreToolResultV1> {
    if harness != "claude-code"
        || event != "PreToolUse"
        || !matches!(
            signals.tool_name.as_deref(),
            Some("Write" | "Edit" | "MultiEdit")
        )
        || signals.sensitive_target
        || signals.command.is_some()
        || signals.package_present
        || !signals.url_values.is_empty()
        || signals.path_values.len() != 1
    {
        return None;
    }
    let declared_home = Path::new(home_dir?);
    let home = canonical(declared_home)?;
    let target = note_target(&signals.path_values[0], declared_home, &home)?;
    let projects = home.join(".claude").join("projects");
    let parts = path_parts(target.strip_prefix(&projects).ok()?)?;
    let [project, "memory", leaf] = parts.as_slice() else {
        return None;
    };
    let declared_projects = declared_home.join(".claude").join("projects");
    if !note_name(leaf)
        || !(own_project(project, payload, &projects, cwd)
            || own_project(project, payload, &declared_projects, cwd))
    {
        return None;
    }
    Some(generic_result(
        generic_action(
            harness,
            event,
            PreToolActionTypeV1::FileWrite,
            PreToolOperationV1::Write,
            true,
            false,
        ),
        "allow",
        "native_exact_safe_file_write",
        "The Rust authority proved this write is a Markdown note in the current project's own Claude memory folder, a plain file that only Claude reads back.",
    ))
}

fn path_parts(relative: &Path) -> Option<Vec<&str>> {
    relative
        .components()
        .map(|component| match component {
            Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect()
}

/// A visible Markdown file name of plain characters, such as `MEMORY.md` or
/// `release-checklist.md`.
pub(super) fn note_name(leaf: &str) -> bool {
    let Some(stem) = leaf.strip_suffix(".md") else {
        return false;
    };
    !stem.is_empty()
        && leaf.len() <= 128
        && !stem.starts_with('.')
        && stem
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// The project folder is the session's own: the one its transcript is
/// filed in, or the one named after its workspace (Claude spells a path with
/// every character that is not a letter or digit as `-`).
fn own_project(project: &str, payload: &Value, projects: &Path, cwd: Option<&str>) -> bool {
    transcript_project(payload, projects) == Some(project)
        || project.starts_with('-')
            && workspace_slugs(cwd)
                .iter()
                .any(|slug| slug == project.trim_start_matches('-'))
}

/// The project folder that holds this session's transcript, when the hook
/// names one under `~/.claude/projects`.
fn transcript_project<'a>(payload: &'a Value, projects: &Path) -> Option<&'a str> {
    let transcript = payload.get("transcript_path")?.as_str()?;
    let relative = Path::new(transcript).strip_prefix(projects).ok()?;
    let parts = path_parts(relative)?;
    (parts.len() >= 2 && parts.last()?.ends_with(".jsonl")).then(|| parts[0])
}

#[cfg(test)]
#[path = "generic_claude_memory_writes_tests.rs"]
mod tests;
