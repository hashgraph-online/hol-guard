//! Command-shape helpers for the `git worktree add` chain proof.
//!
//! The chain proof in `worktree_add_chain` decides which stages of a
//! command belong to the checkout it creates; these decide what one stage
//! is: where a Git read is routed, whether its operands stay inside the
//! checkout, whether a pipeline stage only bounds the previous stage's
//! output, and which directory a `cd` enters.

use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

/// The index of the single `-C` among a Git read's leading options.
pub(super) fn routed_position(segment: &CommandSegmentV1) -> Option<usize> {
    if segment.executable.as_deref() != Some("git") {
        return None;
    }
    let mut position = None;
    let mut index = 0;
    loop {
        match segment.arguments.get(index).map(String::as_str) {
            Some("-P" | "--no-pager" | "--no-optional-locks") => index += 1,
            Some("-C") if position.is_none() => {
                position = Some(index);
                index += 2;
            }
            _ => return position.filter(|position| *position + 1 < segment.arguments.len()),
        }
    }
}

/// The directory `git -C <path>` enters. Git changes directory physically,
/// so the parent is resolved through any symlink and only the final name,
/// which the add itself creates, is taken as spelled.
pub(super) fn dash_c_target(
    value: &str,
    context: super::super::PathContext<'_>,
) -> Option<PathBuf> {
    let expanded;
    let value = if value.starts_with("~/") {
        if cfg!(windows) || !context.shell_home_matches {
            return None;
        }
        expanded = super::super::read_paths::expand_home_read_path(value, context.home_dir)?;
        expanded.as_str()
    } else {
        value
    };
    if !super::valid_path_text(value) {
        return None;
    }
    let supplied = Path::new(value);
    let target = if supplied.is_absolute() {
        supplied.to_path_buf()
    } else {
        std::fs::canonicalize(context.cwd?).ok()?.join(supplied)
    };
    checkout_path(&target)
}

/// The physical path of the checkout an add is creating. Git creates the
/// directories leading to it, so a parent that does not exist yet keeps its
/// missing names below the nearest existing ancestor, exactly as the add's
/// own destination proof spells them.
fn checkout_path(target: &Path) -> Option<PathBuf> {
    let leaf = target.file_name()?;
    let parent = target.parent()?;
    let parent = match std::fs::symlink_metadata(parent) {
        Ok(_) => std::fs::canonicalize(parent).ok()?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            super::super::worktree_writes::canonical_write_target(parent)?
        }
        Err(_) => return None,
    };
    Some(parent.join(leaf))
}

/// A Git read with no leading option that could route it to another
/// repository or override configuration, proven by the configuration probe.
/// The path screens run against the repository's directory rather than the
/// new checkout, so only paths that stay inside the checkout are accepted.
pub(super) fn unrouted_read(
    model: &CanonicalCommandV1,
    index: usize,
    repository: super::super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> bool {
    let arguments = &model.segments[index].arguments;
    arguments
        .iter()
        .take_while(|argument| argument.starts_with('-'))
        .all(|argument| {
            matches!(
                argument.as_str(),
                "-P" | "--no-pager" | "--no-optional-locks"
            )
        })
        && arguments.iter().all(|argument| checkout_relative(argument))
        && super::super::git_remote_ops::proven_read(
            model,
            index,
            repository,
            deadline,
            execution_environment,
        )
}

/// An argument that names nothing outside the checkout: no absolute or
/// home-relative path, no parent step, and no `--no-index` comparison of
/// arbitrary files.
fn checkout_relative(argument: &str) -> bool {
    let value = argument
        .split_once('=')
        .filter(|_| argument.starts_with("--"))
        .map_or(argument, |(_, value)| value);
    !value.starts_with('/')
        && !value.starts_with('~')
        && !value.starts_with('\\')
        && argument != "--no-index"
        && !Path::new(value)
            .components()
            .any(|component| component == Component::ParentDir)
}

/// A bounded `head`, `tail` or `wc` of the previous stage's output. A `wc`
/// reading its standard input prints counts of what it was handed and names
/// no file of its own, so it reveals less than the lines `head` prints.
pub(in crate::pretool) fn stdin_stage(
    segment: &CommandSegmentV1,
    context: super::super::PathContext<'_>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> bool {
    let Some(executable) = segment.executable.as_deref() else {
        return false;
    };
    let bounded = match super::super::executable_basename(executable) {
        "head" | "tail" => {
            super::super::safe_reads::safe_head_tail_stdin_arguments(&segment.arguments)
        }
        "wc" => super::super::safe_reads::safe_word_count_stdin_arguments(&segment.arguments),
        _ => return false,
    };
    segment.environment_names.is_empty()
        && segment.wrapper_chain.is_empty()
        && !segment.path_overridden
        && bounded
        && super::super::git_worktree::trusted_pipeline_command(
            executable,
            context,
            execution_environment,
        )
}

/// The directory `cd <path>` enters. A shell `cd` resolves `..` against its
/// logical `$PWD`, while Git created the checkout at a physical path, so the
/// two agree only when the reported cwd has no symlinked component. The
/// lexical target's parent is then resolved physically and the result is
/// compared with the canonical destination by the caller.
pub(super) fn cd_target(
    segment: &CommandSegmentV1,
    context: super::super::PathContext<'_>,
) -> Option<PathBuf> {
    let [value] = segment.arguments.as_slice() else {
        return None;
    };
    // An unquoted `~/` expands from the shell's HOME, as the add's
    // destination does, and the absolute result skips the CDPATH search.
    let expanded;
    let value = if value.starts_with("~/") {
        if cfg!(windows)
            || !context.shell_home_matches
            || !super::super::directory_targets::home_targets_unquoted(segment)
        {
            return None;
        }
        expanded = super::super::read_paths::expand_home_read_path(value, context.home_dir)?;
        expanded.as_str()
    } else {
        value.as_str()
    };
    if !segment.environment_names.is_empty()
        || !segment.wrapper_chain.is_empty()
        || segment.path_overridden
        || !super::valid_path_text(value)
    {
        return None;
    }
    entered_directory(value, context)
}

/// On Windows a drive-absolute operand is proved: the shell skips the
/// CDPATH search for it and does not resolve it against its logical
/// directory. Its parent must be spelled exactly as its canonical path, so
/// case, short names, junctions and links all stay reviewed, and a `:` past
/// the drive (an alternate data stream) is refused. A `../` operand is
/// proved as the drive path [`relative_drive_target`] spells for it.
#[cfg(windows)]
fn entered_directory(value: &str, context: super::super::PathContext<'_>) -> Option<PathBuf> {
    let lexical;
    let value = if Path::new(value).is_absolute() {
        value
    } else {
        lexical = relative_drive_target(value, context)?;
        lexical.as_str()
    };
    if value.get(2..).is_none_or(|rest| rest.contains(':')) {
        return None;
    }
    let supplied = Path::new(value);
    let parent = supplied.parent()?;
    let leaf = supplied.file_name()?;
    let canonical = std::fs::canonicalize(parent).ok()?;
    (supplied.is_absolute()
        && super::super::directory_targets::exact_drive_spelling(parent.to_str()?, &canonical))
    .then(|| canonical.join(leaf))
}

/// The drive path a `../` operand names from the shell's directory. Git
/// Bash skips the CDPATH search for such an operand and PowerShell has
/// none, and both resolve `..` against the directory they report, lexically.
/// That lands where Git put the checkout only when the reported directory
/// is spelled exactly as its canonical path: no junction, link, short name
/// or case difference sits in it. A backslash, which Git Bash would read
/// differently from PowerShell, stays reviewed.
#[cfg(windows)]
fn relative_drive_target(value: &str, context: super::super::PathContext<'_>) -> Option<String> {
    if !value.starts_with("../") || value.contains('\\') {
        return None;
    }
    let cwd = context.cwd?;
    let canonical = std::fs::canonicalize(cwd).ok()?;
    if !super::super::directory_targets::exact_drive_spelling(cwd, &canonical) {
        return None;
    }
    let mut names: Vec<&str> = cwd
        .split(['/', '\\'])
        .filter(|name| !name.is_empty())
        .collect();
    for name in value.split('/') {
        match name {
            "" => {}
            ".." => {
                // The drive itself is never popped.
                if names.len() < 2 {
                    return None;
                }
                names.pop();
            }
            name => names.push(name),
        }
    }
    (names.len() > 1).then(|| names.join("\\"))
}

#[cfg(not(windows))]
fn entered_directory(value: &str, context: super::super::PathContext<'_>) -> Option<PathBuf> {
    let declared = Path::new(context.cwd?);
    if !declared.is_absolute() || std::fs::canonicalize(declared).ok()? != declared {
        return None;
    }
    // POSIX `cd` searches CDPATH for a relative operand unless it starts
    // with `.` or `..`.
    let supplied = Path::new(value);
    if !supplied.is_absolute() && !value.starts_with("../") && !context.cdpath_unset {
        return None;
    }
    let mut target = PathBuf::new();
    for component in declared.join(supplied).components() {
        match component {
            Component::ParentDir => {
                if !target.pop() {
                    return None;
                }
            }
            Component::CurDir => {}
            other => target.push(other),
        }
    }
    // The shell then enters the lexical target physically, through any
    // symlinked parent such as `/tmp` on macOS, just as `-C` does. A link
    // someone else could swap before the `cd` runs is never followed.
    // Links are checked through the nearest existing ancestor, since Git
    // creates any missing parent along with the checkout.
    let existing = target
        .ancestors()
        .skip(1)
        .find(|ancestor| std::fs::symlink_metadata(ancestor).is_ok())?;
    let home = std::fs::canonicalize(context.home_dir?).ok()?;
    if !super::destination::fixed_symlinks(existing, &home) {
        return None;
    }
    checkout_path(&target)
}

/// A relative path after the `cd` names a file of the new checkout, which
/// the ref supplies. A bare name uses the search path, which
/// `search_path_outside` screens. The add refuses an existing
/// destination, so an absolute path that resolves now names a program
/// outside it; one that does not resolve could only come from the checkout.
pub(super) fn resolved_outside(later: &CommandSegmentV1, destination: &Path) -> bool {
    later.executable.as_deref().is_some_and(|value| {
        !value.contains(['/', '\\'])
            || (Path::new(value).is_absolute()
                && std::fs::canonicalize(value)
                    .is_ok_and(|resolved| !resolved.starts_with(destination)))
    })
}

/// A step that only reads and prints writes no configuration, ref or hook a
/// later Git read in the checkout could pick up, so it leaves the
/// destination proof standing. `cd`, `pushd` and `popd` would move those
/// reads out of the checkout the proof answers for, and `rg` runs a
/// caller-chosen program through `--pre`. A bare name resolves on the
/// search path, which `search_path_outside` screens, never inside the new
/// checkout.
pub(super) fn inert_step(later: &CommandSegmentV1) -> bool {
    later.executable.as_deref().is_some_and(|value| {
        super::super::executable_basename(value) == value
            && !matches!(value, "cd" | "pushd" | "popd" | "rg")
    }) && later.environment_names.is_empty()
        && later.wrapper_chain.is_empty()
        && !later.path_overridden
        && !super::super::control_flow_flatten::command_word_changes_shell_state(&later.text)
        && super::super::search::grep::creates_nothing(later)
}

/// `git checkout -b <name>`, or `git switch -c <name>`, naming no start
/// point. The chain's add proved this commit's `post-checkout` and
/// `reference-transaction` hooks inert, and the new worktree shares the
/// repository those hooks come from. With no start point the step stays on
/// that commit: it writes one new ref, points `HEAD` at it, and changes no
/// file of the working tree, so no filter or textconv runs over a tree the
/// add never read. A start point would name another commit, whose hooks and
/// tree the add never proved, so a second operand is refused.
pub(super) fn new_branch_step(segment: &CommandSegmentV1) -> bool {
    if segment.executable.as_deref() != Some("git")
        || !segment.environment_names.is_empty()
        || !segment.wrapper_chain.is_empty()
        || segment.path_overridden
    {
        return false;
    }
    let mut arguments = segment.arguments.iter().map(String::as_str);
    let mut word = arguments.next();
    while matches!(word, Some("-P" | "--no-pager" | "--no-optional-locks")) {
        word = arguments.next();
    }
    let flag = match word {
        Some("checkout") => "-b",
        Some("switch") => "-c",
        _ => return false,
    };
    arguments.next() == Some(flag)
        && arguments.next().is_some_and(new_branch_name)
        && arguments.next().is_none()
}

/// A branch name Git reads as a name rather than an option or a path out of
/// the repository: no leading dash, no absolute or home spelling, and no
/// parent step.
fn new_branch_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name.starts_with('/')
        && !name.starts_with('~')
        && !name.starts_with('\\')
        && super::valid_path_text(name)
        && !Path::new(name)
            .components()
            .any(|component| component == Component::ParentDir)
}

/// A `mkdir` the write screens admit that creates nothing in or below the
/// new checkout, for every folder it names. The screens read the disk before the add runs, so a
/// tracked symlink the checkout brings (`notes -> ~/.ssh`) could otherwise
/// lead `mkdir -p` out of it.
pub(super) fn proven_mkdir(
    segment: &CommandSegmentV1,
    destination: &Path,
    context: super::super::PathContext<'_>,
) -> bool {
    segment.environment_names.is_empty()
        && segment.wrapper_chain.is_empty()
        && !segment.path_overridden
        && !segment
            .arguments
            .iter()
            .any(|argument| super::super::sensitive_path_argument(argument))
        && super::super::directory_targets::home_targets_unquoted(segment)
        && super::super::safe_reads::safe_file_mutation_arguments(
            "mkdir",
            &segment.arguments,
            context,
        )
        && {
            let mut targets = segment
                .arguments
                .iter()
                .filter(|argument| !argument.starts_with('-'))
                .peekable();
            targets.peek().is_some()
                && targets.all(|target| created_outside(target, destination, context))
        }
}

/// Whether `target` resolves outside `destination`: through the deepest
/// path that exists now, which must not be a dangling link, and then the
/// names still to be created.
fn created_outside(
    target: &str,
    destination: &Path,
    context: super::super::PathContext<'_>,
) -> bool {
    let expanded = if target.starts_with('~') {
        super::super::read_paths::expand_home_read_path(target, context.home_dir)
    } else {
        Some(target.to_owned())
    };
    let (Some(expanded), Some(cwd)) = (
        expanded,
        context.cwd.and_then(|cwd| std::fs::canonicalize(cwd).ok()),
    ) else {
        return false;
    };
    let mut existing = cwd.join(expanded);
    let mut missing = Vec::new();
    while std::fs::symlink_metadata(&existing).is_err() {
        let Some(name) = existing.file_name().map(ToOwned::to_owned) else {
            return false;
        };
        missing.push(name);
        if !existing.pop() {
            return false;
        }
    }
    let Ok(mut resolved) = std::fs::canonicalize(&existing) else {
        return false;
    };
    resolved.extend(missing.iter().rev());
    !resolved.starts_with(destination)
}

/// A step that a permission the user enabled may cover after the `cd` into
/// the new checkout, because nothing about it depends on the directory it
/// runs in. It runs by bare name as a step of its own, not as a stage that
/// reads another step's output, with no environment prefix, wrapper or
/// shell-state change, no redirect, and no operand that names a path: a
/// relative path would be judged against the shell's directory but opened in
/// the checkout. It is also no program that can rewrite the checkout the later
/// Git reads run in (see `tree_writers`).
pub(super) fn permitted_step_shape(later: &CommandSegmentV1) -> bool {
    let quiet = ["2>&1", "2>/dev/null", ">/dev/null"]
        .iter()
        .fold(later.text.clone(), |text, quiet| text.replace(quiet, ""));
    later.pipeline_index == 0
        && later.executable.as_deref().is_some_and(|value| {
            super::super::executable_basename(value) == value
                && !value.contains(['/', '\\'])
                && !matches!(value, "cd" | "pushd" | "popd")
        })
        && later.environment_names.is_empty()
        && later.wrapper_chain.is_empty()
        && !later.path_overridden
        && !super::super::control_flow_flatten::command_word_changes_shell_state(&later.text)
        && !quiet.contains(['>', '<'])
        && later
            .arguments
            .iter()
            .all(|argument| !names_a_path(argument))
        && !super::super::tree_writers::may_rewrite_tree(later)
}

/// An operand, or an option's value, that could name a file: it has a path
/// separator, starts at the home or a dot directory, or expands.
fn names_a_path(argument: &str) -> bool {
    argument.contains(['/', '\\', '$', '*', '?', '[', '`'])
        || argument.split('=').any(|part| part.starts_with(['.', '~']))
}

/// The words of a permitted step that could name a file relative to the
/// directory it runs in: every argument, since an option's value may be the
/// next word (`-F --config`) or attached to it (`-vFconfig`, `--name=value`).
/// `git_worktree::tree_names_any` matches an entry at the end of a word or of
/// any `=` part, so attached values need no expansion here.
pub(super) fn bare_names(later: &CommandSegmentV1) -> Vec<&str> {
    later
        .arguments
        .iter()
        .map(String::as_str)
        .filter(|argument| !matches!(*argument, "2>&1" | "2>/dev/null" | ">/dev/null"))
        .collect()
}
