//! Cleaning up a linked worktree in one `&&` chain: `rm <link>` for the
//! links an agent placed in it (Git refuses to remove a worktree that holds
//! untracked entries), the maintenance step itself -- a non-forced
//! `git worktree remove`, or the `git worktree prune` that drops the records
//! of worktrees already gone -- then reads of what is left, such as
//! `git worktree list` and `git branch -v`.
//!
//! Each step keeps its own proof. A removed link sits at the root of a
//! linked worktree of the session's repository, and removing it leaves its
//! target alone. The worktree removal passes the single-command proof.
//! Later proofs must also survive the paths earlier cleanup can remove.
//! An include or a configuration source that an earlier step can remove keeps
//! the review; one that survives does not.
//! A `;`, `||`, pipe or `cd` anywhere keeps the review.

use super::super::git_session_probe::Probe;
use super::sources::{path_survives, sources_survive};
use crate::{CanonicalCommandV1, CommandSegmentV1};
use guard_contracts::GuardExecutionEnvironmentV1;
use std::path::{Path, PathBuf};
use std::time::Instant;

const MAX_SEGMENTS: usize = 12;

pub(in crate::pretool) fn proven(
    model: &CanonicalCommandV1,
    context: super::super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    let count = model.segments.len();
    if model.confidence != "exact"
        || model.path_overridden
        || !model.wrapper_chain.is_empty()
        || !(2..=MAX_SEGMENTS).contains(&count)
        || !(1..count).all(|index| {
            super::super::worktree_add::separator_between(model, index - 1, index)
                .is_some_and(|separator| separator.trim() == "&&")
        })
    {
        return false;
    }
    // Either maintenance step stands here: a removal, or the prune that drops
    // the records of worktrees already gone. Both pass the single-command
    // proof below, and a prune-led chain -- prune, then read what is left --
    // is the shape an agent reaches for after it finishes with a worktree.
    let Some(removal) = model
        .segments
        .iter()
        .position(|segment| super::parse(segment, context).is_some())
    else {
        return false;
    };
    let mut removed = Vec::new();
    for (index, segment) in model.segments.iter().enumerate() {
        if index < removal {
            if !unlinks(segment, context) {
                return false;
            }
            let Some(paths) = unlink_paths(segment, context) else {
                return false;
            };
            removed.extend(paths);
        } else if super::parse(segment, context).is_some() {
            if !super::proven_alone(model, index, context, deadline, execution_environment) {
                return false;
            }
            let Some(paths) =
                cleanup_paths(segment, context, deadline, execution_environment, &removed)
            else {
                return false;
            };
            removed.extend(paths);
        } else if !label(segment)
            && !reads(
                model,
                index,
                context,
                deadline,
                execution_environment,
                &removed,
            )
        {
            return false;
        }
    }
    true
}

/// The proven unlink removes the directory entry, not the target it resolves
/// to. Keep that distinction when checking configuration source paths.
fn unlink_paths(
    segment: &CommandSegmentV1,
    context: super::super::PathContext<'_>,
) -> Option<Vec<PathBuf>> {
    let cwd = Path::new(context.cwd?);
    let mut options = true;
    let mut paths = Vec::new();
    for argument in &segment.arguments {
        match argument.as_str() {
            "--" if options => options = false,
            "-f" if options => {}
            _ => {
                options = false;
                let path = cwd.join(argument);
                paths.push(
                    std::fs::canonicalize(path.parent()?)
                        .ok()?
                        .join(path.file_name()?),
                );
            }
        }
    }
    Some(paths)
}

/// Every path the maintenance may delete. For pruning, that is each registry
/// entry Git could drop; an entry that names a checkout still on disk, or is
/// locked, stays, so a read from inside that checkout keeps its proof.
fn cleanup_paths(
    segment: &CommandSegmentV1,
    context: super::super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
    removed: &[PathBuf],
) -> Option<Vec<PathBuf>> {
    let (leading, maintenance) = super::parse(segment, context)?;
    let executable = segment.executable.as_deref()?;
    let probe = Probe::new(
        executable,
        leading,
        context,
        deadline,
        execution_environment,
    )?;
    let repository = super::routed_directory(leading, &probe.cwd)?;
    if !sources_survive(&probe, removed) {
        return None;
    }
    match maintenance {
        super::Maintenance::Prune => {
            // A dry run reports what a prune would drop and deletes nothing.
            if segment
                .arguments
                .iter()
                .any(|flag| matches!(flag.as_str(), "-n" | "--dry-run"))
            {
                return Some(Vec::new());
            }
            let common = if repository
                .join(".git")
                .symlink_metadata()
                .is_ok_and(|m| m.is_dir())
            {
                repository.join(".git")
            } else {
                super::super::worktree_writes::linked_worktree_common_dir(&repository)?
            };
            let registry = common.join("worktrees");
            match registry.symlink_metadata() {
                Ok(metadata) if metadata.is_dir() => prunable_entries(&registry, removed),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(Vec::new()),
                _ => None,
            }
        }
        super::Maintenance::Remove(target) => {
            let placed = repository.join(target);
            if super::absent(&placed) {
                return Some(Vec::new());
            }
            let worktree = std::fs::canonicalize(placed).ok()?;
            let admin = super::super::git_routes::linked_worktree_admin(&worktree, &repository)?;
            if !removed.is_empty() {
                // The removal itself runs a cleanliness check in its target,
                // so the target's configuration must survive as well.
                let mut routed = leading.to_vec();
                routed.extend(["-C".to_owned(), target.to_owned()]);
                let target_probe = Probe::new(
                    executable,
                    &routed,
                    context,
                    deadline,
                    execution_environment,
                )?;
                if !sources_survive(&target_probe, removed) {
                    return None;
                }
            }
            Some(vec![worktree, admin])
        }
    }
}

/// A registration is potentially prunable unless its backlink survives all
/// earlier removals. Duplicate destinations also make the outcome uncertain.
pub(super) fn prunable_entries(registry: &Path, removed: &[PathBuf]) -> Option<Vec<PathBuf>> {
    const MAX_ENTRIES: usize = 256;
    let registry = std::fs::canonicalize(registry).ok()?;
    let mut destinations = std::collections::BTreeSet::new();
    let mut prunable = Vec::new();
    for (count, entry) in std::fs::read_dir(&registry).ok()?.enumerate() {
        if count >= MAX_ENTRIES {
            return None;
        }
        let path = entry.ok()?.path();
        if !path.symlink_metadata().ok()?.is_dir() {
            prunable.push(path);
            continue;
        }
        let marker = super::super::worktree_writes::bounded_git_metadata(&path.join("gitdir"))
            .map(|text| path.join(text.trim_end_matches(['\r', '\n'])));
        if let Some(marker) = marker.filter(|marker| {
            path_survives(marker, removed)
                && marker
                    .symlink_metadata()
                    .is_ok_and(|metadata| metadata.is_file())
        }) {
            if !destinations.insert(std::fs::canonicalize(marker).ok()?) {
                return None;
            }
        } else {
            // Even a lock is not used as proof of survival for an unreadable
            // or disappearing backlink.
            prunable.push(path);
        }
    }
    Some(prunable)
}

/// `rm [-f] [--] <link>...` over links at the root of linked worktrees of
/// the session's repository.
fn unlinks(segment: &CommandSegmentV1, context: super::super::PathContext<'_>) -> bool {
    plain_step(segment) && super::super::directory_targets::sibling::link_removal(segment, context)
}

pub(super) fn safe_read_route(leading: &[String]) -> bool {
    let mut words = leading.iter().map(String::as_str);
    while let Some(flag) = words.next() {
        match flag {
            "-C" if words.next().is_some() => {}
            "--no-pager" | "-P" => {}
            _ => return false,
        }
    }
    true
}

/// A read the segment proofs accept on its own; a Git read must also be
/// proven helper-free by the configuration probe.
fn reads(
    model: &CanonicalCommandV1,
    index: usize,
    context: super::super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
    removed: &[PathBuf],
) -> bool {
    let segment = &model.segments[index];
    let Some(executable) = segment.executable.as_deref() else {
        return false;
    };
    if executable == "cd" {
        return false;
    }
    if super::super::executable_basename(executable) == "git" {
        if !plain_step(segment) {
            return false;
        }
        if !removed.is_empty() {
            let Some(remaining) =
                crate::command_compatibility::git_routed_arguments(&segment.arguments, context)
            else {
                return false;
            };
            let leading = &segment.arguments[..segment.arguments.len() - remaining.len()];
            if !safe_read_route(leading) {
                return false;
            }
            let Some(probe) = Probe::new(
                executable,
                leading,
                context,
                deadline,
                execution_environment,
            ) else {
                return false;
            };
            if !sources_survive(&probe, removed) {
                return false;
            }
        }
        // `git worktree list` has no configuration probe; it keeps the
        // segment proof it gets alone, pager screen included.
        let listing = matches!(
            segment.arguments.as_slice(),
            [worktree, list] | [worktree, list, _]
                if worktree == "worktree"
                    && list == "list"
                    && segment.arguments.get(2).is_none_or(|flag| flag == "--porcelain")
        );
        return super::super::git_local_writes::configured_read(
            model,
            index,
            context,
            deadline,
            execution_environment,
        ) || (listing
            && super::super::segment_proof::exact_safe_segment_with_context(
                model, segment, false, context,
            ));
    }
    // `ls <dir> 2>&1` merges its error into the output it already prints.
    let merged = super::super::stderr_merge::without_stderr_merge(segment);
    let segment = merged.as_ref().unwrap_or(segment);
    super::super::segment_proof::cwd_read_executable(Some(executable))
        && plain_step(segment)
        && super::super::segment_proof::exact_safe_segment_with_context(
            model, segment, false, context,
        )
}

/// `echo ---` or `echo done`: a separator or label the agent prints between
/// the steps. It reads nothing and writes only its own words.
fn label(segment: &CommandSegmentV1) -> bool {
    segment.executable.as_deref() == Some("echo")
        && plain_step(segment)
        && !segment
            .text
            .contains(['"', '\'', '\\', '*', '?', '[', '{', '~'])
        && !segment.arguments.is_empty()
        && segment.arguments.iter().all(|word| {
            !word.is_empty()
                && word.len() <= 32
                && (word.bytes().all(|byte| byte == b'-') || !word.starts_with('-'))
                && word.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'=' | b':' | b'.')
                })
        })
}

fn plain_step(segment: &CommandSegmentV1) -> bool {
    segment.pipeline_index == 0
        && segment.environment_names.is_empty()
        && segment.wrapper_chain.is_empty()
        && !segment.path_overridden
        && !segment
            .text
            .contains(['>', '<', '$', '`', '|', '&', ';', '\n', '\r'])
}
