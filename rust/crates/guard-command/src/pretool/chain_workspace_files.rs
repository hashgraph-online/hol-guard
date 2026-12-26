//! One file step beside steps that only print: `cp a.md docs/b.md && echo ok`,
//! `mv draft.md docs/final.md; ls docs`, `cp a.ts b.ts; gh pr view 7`.
//!
//! Each of these file steps is proven on its own against the files on disk,
//! and the steps around it are read-only, so the question here is whether one
//! step can undo what was proven for another. `cp` without a recursive flag
//! reads through a link and writes a regular file, `touch` creates one, and
//! neither renames, links, removes or changes directory. `mv` is proven only
//! for a regular file taking a name that is free, and a recursive copy only
//! for a tree without links taking a new name. A later read therefore opens
//! the file its own proof saw, or one of these files, whose content passed
//! the same read proof as a source.
//!
//! A moved file or a copied tree must be the only file step: a second one
//! could write over the only copy of what the first one moved.
//!
//! A copy that lists its sources with a pattern must be the first step. The
//! pattern was read before the chain ran, and an earlier step could add a file
//! it matches.
//!
//! The file must land in the project, wherever its folders really lead, and
//! take no part in a pipeline. A file
//! out of a hidden folder elsewhere, `cp ~/.tool/guide.md notes.md`, keeps the
//! question it had in a chain.

use super::readers::{gh_only_reads, gh_read, PRINTERS};
use super::{plain_segments, CHAIN_PEERS};
use crate::pretool::read_paths::expand_home_read_path;
use crate::pretool::safe_writes::attribute_flags;
use crate::pretool::stderr_merge::without_quiet_stderr;
use crate::pretool::workspace_contained::entry::judged_beside_a_write;
use crate::pretool::{sed_edits, PathContext};
use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::path::{Component, Path};

/// Whether `segment` prints and leaves every file alone, going by its name.
/// Its own proof still decides what it may read.
pub(super) fn only_prints(segment: &CommandSegmentV1, executable: &str) -> bool {
    (CHAIN_PEERS.contains(&executable) && executable != "cp")
        || PRINTERS.contains(&executable)
        || (executable == "gh" && gh_read(segment) && gh_only_reads(segment))
}

/// Whether `segment` only reads: a step that prints, or `awk` or `sed` without
/// an in-place edit, whose output is not sent to a file.
pub(in crate::pretool) fn only_reads(segment: &CommandSegmentV1) -> bool {
    let quiet = without_quiet_stderr(segment);
    let segment = quiet.as_ref().unwrap_or(segment);
    let written = |word: &String| {
        word.trim_start_matches(|letter: char| letter.is_ascii_digit() || letter == '&')
            .starts_with('>')
    };
    !segment.arguments.iter().any(written)
        && segment.executable.as_deref().is_some_and(|executable| {
            only_prints(segment, executable)
                || executable == "awk"
                || (executable == "sed" && !sed_edits::in_place_segment(segment))
        })
}

/// Whether every step of a chain is a plain file copy, a `touch` or a step
/// that only prints.
pub(super) fn copies_beside_reads(model: &CanonicalCommandV1, context: PathContext<'_>) -> bool {
    model.segments.len() > 1
        && plain_segments(model, |segment, executable| {
            only_prints(segment, executable)
                || executable == "touch"
                || (executable == "cp"
                    && !recursive(segment)
                    && !names_a_hidden_place(segment)
                    && (!lists_by_pattern(segment) || is_first(model, segment))
                    && lands_in_the_project(model, segment, context))
        })
}

/// Whether `segment` is the only step of its chain that is not a print. It
/// covers one `mv` or one recursive `cp`. Beside a redirect to a file neither
/// is covered: `mv a b && echo x > b` writes over the only copy, and `model` no
/// longer shows the redirect.
pub(in crate::pretool) fn lone_file_step(
    model: &CanonicalCommandV1,
    segment: &CommandSegmentV1,
    context: PathContext<'_>,
) -> bool {
    let prints = |step: &CommandSegmentV1| {
        step.executable
            .as_deref()
            .is_some_and(|executable| only_prints(step, executable))
    };
    model.segments.len() > 1
        && !judged_beside_a_write()
        && !names_a_hidden_place(segment)
        && lands_in_the_project(model, segment, context)
        && model.segments.iter().filter(|step| !prints(step)).count() == 1
        && plain_segments(model, |step, _| prints(step) || step.span == segment.span)
}

/// Whether `segment` is the first step of its chain. A step is told by where it
/// stands, because a proof may hold a copy without its `2>&1`.
fn is_first(model: &CanonicalCommandV1, segment: &CommandSegmentV1) -> bool {
    model
        .segments
        .first()
        .is_some_and(|first| first.span == segment.span)
}

fn lists_by_pattern(segment: &CommandSegmentV1) -> bool {
    segment
        .arguments
        .iter()
        .any(|word| word.contains(['*', '?', '[', '{']))
}

/// Whether a file step writes below the current folder and stands outside any
/// pipeline.
fn lands_in_the_project(
    model: &CanonicalCommandV1,
    segment: &CommandSegmentV1,
    context: PathContext<'_>,
) -> bool {
    let piped = segment.pipeline_index > 0
        || model
            .segments
            .iter()
            .skip_while(|step| step.span != segment.span)
            .nth(1)
            .is_some_and(|next| next.pipeline_index > 0);
    let below = |target: &str| {
        let path = Path::new(target);
        !target.starts_with(['~', '$'])
            && !path.components().any(|part| part == Component::ParentDir)
            && (path.is_relative() || context.cwd.is_some_and(|cwd| path.starts_with(cwd)))
            && leads_below(path, context)
    };
    let quiet = without_quiet_stderr(segment);
    let arguments = &quiet.as_ref().unwrap_or(segment).arguments;
    !piped && arguments.last().is_some_and(|word| below(word))
}

/// Whether the deepest part of `path` that exists really lies in the current
/// folder, so that no link on the way leads the write out of it.
fn leads_below(path: &Path, context: PathContext<'_>) -> bool {
    let Some(cwd) = context.cwd else {
        return false;
    };
    let cwd = expand_home_read_path(cwd, context.home_dir).unwrap_or_else(|| cwd.to_owned());
    let Ok(root) = std::fs::canonicalize(&cwd) else {
        return false;
    };
    Path::new(&cwd)
        .join(path)
        .ancestors()
        .find(|part| part.symlink_metadata().is_ok())
        .and_then(|part| std::fs::canonicalize(part).ok())
        .is_some_and(|part| part.starts_with(root))
}

/// Whether a file step names a hidden entry by a path from the home folder or
/// the root.
fn names_a_hidden_place(segment: &CommandSegmentV1) -> bool {
    segment
        .arguments
        .iter()
        .any(|word| word.starts_with(['~', '/', '$']) && word.contains("/."))
}

/// Whether a `cp` carries any flag but the ones that keep attributes or name
/// each copy. A flag this does not know counts as recursive.
fn recursive(segment: &CommandSegmentV1) -> bool {
    segment
        .arguments
        .iter()
        .take_while(|word| *word != "--")
        .any(|word| word.starts_with('-') && !attribute_flags(word))
}

#[cfg(test)]
#[path = "chain_workspace_files_tests.rs"]
mod tests;
