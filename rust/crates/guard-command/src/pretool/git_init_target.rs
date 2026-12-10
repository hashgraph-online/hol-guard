//! `git init` of a new directory.
//!
//! Initializing a repository copies Git's template directory into it, and a
//! configured `init.templateDir` can copy in hooks that later commands there
//! would run. A target that does not exist yet gets a repository with Git's
//! own samples and touches nothing else when it sits where `git clone` and
//! `git worktree add` may create a checkout: directly inside a temporary
//! directory only the user can write, directly in the sticky shared root or
//! the user's private macOS temporary directory, in an existing directory
//! below the home directory that a bounded native write may reach, or
//! directly in the agent's workspace, where `mkdir` may create the same
//! directory. `mkdir -p todo-app && cd todo-app && git init`
//! makes the same new repository by entering the directory first. A
//! configured template directory, a conditional include that could set one
//! for the new repository, a target that already exists and every other
//! `init` option keep their review.

use super::git_remote_config::GitConfig;
use crate::CanonicalCommandV1;
use std::path::{Component, Path};
use std::time::Instant;

pub(crate) const REASON: &str = "native_exact_safe_git_init_target";

/// The target of `init [-q] [-b NAME] TARGET`, given the arguments after
/// `init`; `None` for every other form.
pub(crate) fn target(arguments: &[String]) -> Option<&str> {
    let mut target = None;
    let mut options = Vec::new();
    let mut index = 0;
    while let Some(argument) = arguments.get(index) {
        if argument == "-b" {
            options.push(argument.clone());
            index += 1;
            options.push(arguments.get(index)?.clone());
        } else if argument.starts_with('-') {
            options.push(argument.clone());
        } else if target.replace(argument.as_str()).is_some() {
            return None;
        }
        index += 1;
    }
    let target = target.filter(|value| !value.is_empty() && *value != ".")?;
    crate::pretool::init_arguments(&options).map(|_| target)
}

/// A target without parent components, absolute or below the working
/// directory; the native proof still decides where it may sit.
pub(crate) fn plain_target(target: &str) -> bool {
    Path::new(target)
        .components()
        .all(|component| !matches!(component, Component::ParentDir))
}

/// A lone `git init` of a fresh directory below an owned temporary
/// directory, directly in a temporary root or below the home directory, with
/// no template directory configured. The same parents `git worktree add` and
/// `git clone` may check out into.
pub(in crate::pretool) fn exact_safe_command(
    model: &CanonicalCommandV1,
    context: super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> Option<(&'static str, &'static str)> {
    let [segment] = model.segments.as_slice() else {
        return None;
    };
    if model.confidence != "exact" || model.path_overridden || !model.wrapper_chain.is_empty() {
        return None;
    }
    fresh(segment, context, deadline, execution_environment)?;
    Some((
        REASON,
        "The Rust command authority proved this Git command creates a new repository in a directory that does not exist yet under the user's home or temporary directory, with no configured template.",
    ))
}

pub(crate) const ENTERED_REASON: &str = "native_exact_safe_git_init_entered";

/// `mkdir [-p] <dir> && cd <dir> && git init [-q] [-b NAME]`: the new
/// repository `git init <dir>` would make, created by entering the fresh
/// directory first. Every step runs only after the one before it succeeded,
/// and the directory does not exist yet, so `git init` runs in the empty
/// directory `mkdir` just made or not at all.
pub(in crate::pretool) fn exact_safe_entered_chain(
    model: &CanonicalCommandV1,
    context: super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> Option<(&'static str, &'static str)> {
    let (executable, target) = entered_chain(model)?;
    if !lookups_survive_cd(executable, execution_environment) {
        return None;
    }
    // `cd` searches CDPATH for a relative operand that does not start with a
    // `.` or `..` component, and could enter some other directory.
    let first = Path::new(target).components().next();
    if !Path::new(target).is_absolute()
        && !matches!(first, Some(Component::CurDir))
        && !context.cdpath_unset
    {
        return None;
    }
    fresh_target(executable, target, context, deadline, execution_environment)?;
    Some((
        ENTERED_REASON,
        "The Rust command authority proved this chain creates a directory that does not exist yet under the user's home or temporary directory and starts a new repository there, with no configured template.",
    ))
}

/// Whether the Git a step after `cd` starts, and the configuration it reads,
/// are the ones the probe checked from the working directory. A relative
/// executable path, an empty or relative `PATH` entry, or a relative
/// `XDG_CONFIG_HOME` resolves against the directory the step runs in, so
/// after `cd` it could name another program or another configuration file.
pub(in crate::pretool) fn lookups_survive_cd(
    executable: &str,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> bool {
    let Some(environment) = execution_environment else {
        return false;
    };
    let executable = Path::new(executable);
    (steady(executable) || executable.components().count() == 1 && executable != Path::new(".."))
        && !environment.path.is_empty()
        && std::env::split_paths(&environment.path).all(|directory| steady(&directory))
        && environment
            .xdg_config_home
            .as_deref()
            .is_none_or(|directory| steady(Path::new(directory)))
}

/// An absolute path with no `..` component that does not start below
/// `/proc` or `/dev/fd`: one that names the same place from any directory.
/// A `..` after `/proc/self/cwd` would otherwise climb from the directory of
/// whichever process resolves it.
fn steady(path: &Path) -> bool {
    path.is_absolute()
        && !path
            .components()
            .any(|component| component == Component::ParentDir)
        && !super::git_config_trust::process_relative(path)
}

/// The `git` executable and the directory of a chain of the shape above.
fn entered_chain(model: &CanonicalCommandV1) -> Option<(&str, &str)> {
    let [mkdir, cd, init] = model.segments.as_slice() else {
        return None;
    };
    if model.confidence != "exact"
        || model.uncertainty_reason.is_some()
        || model.path_overridden
        || !model.wrapper_chain.is_empty()
    {
        return None;
    }
    let plain = |segment: &crate::CommandSegmentV1| {
        segment.wrapper_chain.is_empty()
            && segment.environment_names.is_empty()
            && !segment.path_overridden
            && segment.pipeline_index == 0
            && !segment.text.contains(['>', '<', '$', '`', '~', '\n', '\r'])
            && super::directory_targets::drive_targets_quoted(segment)
            && super::directory_targets::home_targets_unquoted(segment)
    };
    let and_chained = (1..3).all(|index| {
        super::worktree_add::separator_between(model, index - 1, index)
            .is_some_and(|separator| separator.trim() == "&&")
    });
    if !and_chained || ![mkdir, cd, init].into_iter().all(plain) {
        return None;
    }
    let target = match mkdir.arguments.as_slice() {
        [flag, target] if flag == "-p" || flag == "--parents" => target,
        [target] => target,
        _ => return None,
    };
    // A `..` resolves differently for `mkdir` and a logical `cd` once a link
    // is on the way, so only a plain path names the same directory for both.
    if mkdir.executable.as_deref() != Some("mkdir")
        || cd.executable.as_deref() != Some("cd")
        || target.is_empty()
        || target.starts_with('-')
        || Path::new(target)
            .components()
            .any(|component| component == Component::ParentDir)
        || cd.arguments.as_slice() != std::slice::from_ref(target)
    {
        return None;
    }
    let executable = init.executable.as_deref()?;
    // Only options: an operand would start the repository somewhere else.
    if super::executable_basename(executable) != "git"
        || init.arguments.first().map(String::as_str) != Some("init")
        || crate::pretool::init_arguments(&init.arguments[1..]).is_none()
    {
        return None;
    }
    Some((executable, target.as_str()))
}

/// The effective and repository configuration the session's Git reads for
/// one `git init` step of the form above, or `None` when the step is not
/// that form or a template directory could apply.
pub(in crate::pretool) fn fresh(
    segment: &crate::CommandSegmentV1,
    context: super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> Option<(GitConfig, GitConfig)> {
    let executable = segment.executable.as_deref()?;
    if super::executable_basename(executable) != "git"
        || segment.pipeline_index != 0
        || segment.path_overridden
        || !segment.wrapper_chain.is_empty()
        || !segment.environment_names.is_empty()
        || segment.text.contains(['>', '<', '$', '`', '~', '\n', '\r'])
        || !super::directory_targets::drive_targets_quoted(segment)
        || !super::directory_targets::home_targets_unquoted(segment)
        || segment.arguments.first().map(String::as_str) != Some("init")
    {
        return None;
    }
    fresh_target(
        executable,
        target(&segment.arguments[1..])?,
        context,
        deadline,
        execution_environment,
    )
}

/// The configuration for a new repository at `target`, as spelled, or `None`
/// when the directory exists, sits anywhere a checkout may not, or a
/// template directory could apply.
fn fresh_target(
    executable: &str,
    spelled: &str,
    context: super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> Option<(GitConfig, GitConfig)> {
    // The parser preserves glob and brace patterns in arguments. An absent
    // literal spelling proves nothing about an existing shell-expanded
    // directory, including targets under a permitted temporary root.
    if spelled.contains(['*', '?', '[', ']', '{', '}', '(', ')']) {
        return None;
    }
    let target = Path::new(spelled);
    let target = if target.is_absolute() {
        target.to_path_buf()
    } else {
        Path::new(context.cwd?).join(target)
    };
    let Some(Component::Normal(name)) = target.components().next_back() else {
        return None;
    };
    let parent = std::fs::canonicalize(target.parent()?).ok()?;
    let fresh = |path: &Path| {
        std::fs::symlink_metadata(path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    };
    if name.to_string_lossy().starts_with('.')
        || !fresh(target.as_path())
        || !fresh(parent.join(name).as_path())
    {
        return None;
    }
    // The same places a local clone may create its copy: the parent must
    // exist, and the new directory must be one a bounded write may reach.
    // A new directory directly in the working directory is the one `mkdir`
    // may create there, wherever the workspace itself sits.
    let in_workspace = || {
        context
            .cwd
            .and_then(|cwd| std::fs::canonicalize(cwd).ok())
            .is_some_and(|cwd| cwd == parent)
            && super::safe_writes::bounded_new_directory_write_target(
                spelled,
                context.home_dir,
                context.cwd,
            )
    };
    let placed = super::git_routes::temporary_checkout_parent(&parent, context)
        || super::worktree_add::fresh_destination(
            spelled,
            context,
            super::worktree_add::MissingParents::Required,
        )
        .is_some()
        || in_workspace();
    if !placed {
        return None;
    }
    let probe = super::git_session_probe::Probe::new(
        executable,
        &[],
        context,
        deadline,
        execution_environment,
    )?;
    let (effective, repository) = probe.config()?;
    let git_dir = parent.join(name).join(".git");
    let templated = effective.keys().any(|key| {
        key.eq_ignore_ascii_case("init.templatedir")
            || super::git_conditional_include::could_apply(key, &git_dir, context.home_dir)
    });
    (!templated).then_some((effective, repository))
}
