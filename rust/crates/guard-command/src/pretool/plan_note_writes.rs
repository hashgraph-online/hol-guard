//! Plan notes an agent files in its own harness home.
//!
//! Codex and Claude Code keep their plan documents in `~/.codex/plans` and
//! `~/.claude/plans`. Both directories sit inside a harness home that also
//! holds configuration, hooks and instructions, so every write there was held
//! for review, and because each note has its own name a saved approval never
//! covered the next one. A plan document runs nothing and no harness loads it
//! as configuration, so a regular Markdown file directly inside one of those
//! directories is an ordinary write, like a document in a repository.
//!
//! An agent with more than one document for a plan gives the plan a folder,
//! `~/.codex/plans/<plan>/NOTES.md`, and creates that folder itself. A note
//! there is the same document, a few visible folders down, and making the
//! folder writes nothing. A folder named for something a harness loads, such
//! as `skills` or `hooks`, is not one, wherever it sits.
//!
//! Claude Code files the notes of its own memory the same way, one Markdown
//! file each in `~/.claude/projects/<project>/memory`, and asks the agent to
//! write them. A topic note there is a document too. The folder's
//! `MEMORY.md` index is not: Claude Code loads it into every session of the
//! project, as it loads `CLAUDE.md`, so a write to it keeps its review.
//!
//! Nothing else below a harness home is: configuration, hooks, rules, skills
//! and instruction files, a hidden or non-Markdown name, a hidden folder, a
//! path reached through a link, and a home that itself lies inside a harness
//! directory all keep their review. Every other write screen still applies to
//! the note.

use std::path::{Component, Path};

use super::super::read_paths::expand_home_read_path;
use crate::harness_config_names::{path_parts_protected, HARNESS_INSTRUCTION_FILES};

/// The harness plan directories below the user's home.
const PLAN_DIRECTORIES: [[&str; 2]; 2] = [[".codex", "plans"], [".claude", "plans"]];

/// The folders a plan may nest its notes in, and the names among them that a
/// harness reads configuration or instructions from.
const MAX_PLAN_FOLDERS: usize = 3;
const HARNESS_LOADED_FOLDERS: [&str; 11] = [
    "agents",
    "chatmodes",
    "commands",
    "extensions",
    "hooks",
    "instructions",
    "mcp",
    "plugins",
    "prompts",
    "rules",
    "skills",
];

/// The index of a Claude Code memory folder, loaded into every session.
const MEMORY_INDEX: &str = "memory.md";

/// The ordinary names of `path`, or `None` when one is not valid UTF-8.
fn normal_parts(path: &Path) -> Option<Vec<&str>> {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_str()),
            _ => None,
        })
        .collect()
}

/// A visible Markdown name that is not an agent instruction file.
pub(super) fn plan_note_name(name: &str) -> bool {
    !name.starts_with('.')
        && Path::new(name)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("md"))
        && !name
            .chars()
            .any(|value| value.is_control() || matches!(value, ':' | '\\' | '/'))
        && !HARNESS_INSTRUCTION_FILES.contains(&name.to_ascii_lowercase().as_str())
}

/// The visible folders a plan keeps its notes in, at most
/// [`MAX_PLAN_FOLDERS`] deep and none of them one a harness loads from.
fn plan_folders(folders: &[&str]) -> bool {
    folders.len() <= MAX_PLAN_FOLDERS
        && folders.iter().all(|name| {
            !name.starts_with('.')
                && !name
                    .chars()
                    .any(|value| value.is_control() || matches!(value, ':' | '\\' | '/'))
                && !HARNESS_LOADED_FOLDERS.contains(&name.to_ascii_lowercase().as_str())
        })
}

/// A visible project folder name below `~/.claude/projects`.
fn project_folder_name(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('.') && !name.chars().any(char::is_control)
}

/// The existing folder a note needs, as the number of leading `parts` naming
/// it, or `None` when the home-relative `parts` name no note: a plan note
/// inside a plan directory or a plan's own folder below it, or a topic note
/// directly inside a Claude Code project's memory folder. The memory index is
/// not a topic note.
fn note_parts(parts: &[&str]) -> Option<usize> {
    match parts {
        [harness, plans, folders @ .., name] if PLAN_DIRECTORIES.contains(&[*harness, *plans]) => {
            (plan_folders(folders) && plan_note_name(name)).then_some(2)
        }
        [".claude", "projects", project, "memory", name] => (project_folder_name(project)
            && plan_note_name(name)
            && !name.eq_ignore_ascii_case(MEMORY_INDEX))
        .then_some(4),
        _ => None,
    }
}

/// The parts of `canonical` below `home`. A home that lies inside a harness
/// directory is not a home to trust here.
fn home_parts<'a>(canonical: &'a Path, home: &Path) -> Option<Vec<&'a str>> {
    (!path_parts_protected(normal_parts(home)?.iter().copied()))
        .then(|| canonical.strip_prefix(home).ok().and_then(normal_parts))
        .flatten()
}

/// Whether the first `count` of `parts` name a real folder below `home`.
fn real_folder(home: &Path, parts: &[&str], count: usize) -> bool {
    let folder = parts
        .iter()
        .take(count)
        .fold(home.to_path_buf(), |path, part| path.join(part));
    std::fs::symlink_metadata(folder).is_ok_and(|metadata| metadata.is_dir())
}

/// Whether the resolved `canonical` path is a Markdown note (see
/// [`note_parts`]) inside the verified, resolved `home`, with its plan or
/// memory directory in place as a real folder, and not an existing program.
/// A plan's own folder may be new. The caller has resolved every link and
/// applies the remaining write screens.
pub(in crate::pretool) fn plan_note_path(canonical: &Path, home: &Path) -> bool {
    let Some(parts) = home_parts(canonical, home) else {
        return false;
    };
    note_parts(&parts).is_some_and(|count| real_folder(home, &parts, count))
        // Truncating an existing program replaces what a later step may run.
        // The resolved path is checked, so a `~` spelling cannot hide an
        // execute bit from a check that reads it relative to the working
        // directory.
        && !canonical.to_str().is_none_or(|canonical| {
            crate::pretool::curl_reads::output_targets::existing_executable(canonical, None)
        })
}

/// Whether the resolved `canonical` path is a plan's own folder, or one
/// inside it, below a plan directory that is in place. Such a folder may be
/// created for the notes that go in it.
fn plan_folder_path(canonical: &Path, home: &Path) -> bool {
    home_parts(canonical, home).is_some_and(|parts| match parts.as_slice() {
        [harness, plans, folders @ ..] => {
            PLAN_DIRECTORIES.contains(&[*harness, *plans])
                && !folders.is_empty()
                && plan_folders(folders)
                && real_folder(home, &parts, 2)
        }
        _ => false,
    })
}

/// The one thing below a harness home that a write may reach: a note, or the
/// folder a plan keeps its notes in when the write makes a `directory`.
pub(super) fn plan_path(canonical: &Path, home: &Path, directory: bool) -> bool {
    if directory {
        plan_folder_path(canonical, home)
    } else {
        plan_note_path(canonical, home)
    }
}

/// A write target that is a plan note and passes the whole bounded write
/// proof. Redirect and heredoc targets use it, because `~` and home-rooted
/// spellings are otherwise never removed from a command.
pub(in crate::pretool) fn plan_note_write_target(
    value: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    if !value.contains("/plans/") && !value.contains("/memory/") {
        return false;
    }
    let Some(home) = home_dir.and_then(|home| std::fs::canonicalize(home).ok()) else {
        return false;
    };
    let expanded = expand_home_read_path(value, home_dir).unwrap_or_else(|| value.to_owned());
    let path = Path::new(&expanded);
    path.is_absolute()
        && super::super::worktree_writes::canonical_write_target(path)
            .is_some_and(|canonical| plan_note_path(&canonical, &home))
        && super::bounded_native_file_write_target(value, home_dir, cwd)
}

/// The operands a plain `cp` or `touch` only reads, when the whole command
/// passes its bounded proof and every path it writes is a plan note. `cp`
/// reads its one source; `touch` reads nothing. The command-extension layer
/// holds any write that names a harness directory, and this tells it the one
/// such write that changes no configuration. What the sources are called is
/// left to the caller.
pub(crate) fn plan_note_write_sources<'a>(
    command: &str,
    arguments: &'a [String],
    context: super::super::PathContext<'_>,
) -> Option<&'a [String]> {
    let operands = match arguments {
        [separator, rest @ ..] if separator == "--" => rest,
        _ => arguments,
    };
    let note = |value: &str| plan_note_write_target(value, context.home_dir, context.cwd);
    match (command, operands) {
        ("cp", [source, destination]) => {
            // A destination folder takes the source's own name.
            let named = Path::new(source)
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| note(&format!("{}/{name}", destination.trim_end_matches('/'))));
            ((note(destination) || named) && super::safe_copy_arguments(arguments, context))
                .then(|| std::slice::from_ref(source))
        }
        ("touch", [target]) => (note(target)
            && super::safe_file_mutation_arguments(command, arguments, context))
        .then_some(&[][..]),
        _ => None,
    }
}

#[cfg(test)]
#[path = "plan_note_writes_tests.rs"]
mod tests;
