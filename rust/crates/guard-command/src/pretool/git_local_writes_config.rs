//! The configuration a local write needs quiet, and the `stash show` flags
//! that keep a named diff driver from running.

use super::super::git_remote_config::GitConfig;
use super::super::git_remote_ops::include_reaches_tree;
use super::super::git_session_probe::Probe;
use super::hooks::CHECKOUT_HOOKS;
use crate::CanonicalCommandV1;
use std::path::{Component, Path};

/// Whether every setting in front of the Git step only names the commit
/// identity or adjusts output; none can choose a program Git runs.
pub(super) fn identity_only(segment: &crate::CommandSegmentV1) -> bool {
    segment
        .environment_names
        .iter()
        .all(|name| crate::command_compatibility::inert_git_environment_name(name))
}

/// Whether the effective configuration signs commits without `-S`.
pub(in crate::pretool) fn signs_by_default(effective: &GitConfig) -> bool {
    effective.get("commit.gpgsign").is_some_and(|values| {
        values
            .iter()
            .any(|value| !super::super::git_remote_ops::pull::disabled(value))
    })
}

/// Whether the effective configuration lets these writes start no program.
/// Commit signing is left to the caller: only a write that creates a commit
/// runs the signing program, and [`signs_by_default`] reports it.
pub(in crate::pretool) fn inert(effective: &GitConfig, repository: &GitConfig) -> bool {
    inert_with(effective, repository, false, false)
}

/// Whether one of `writes` can change the configuration a step obeys after
/// this probe read it.
pub(super) fn rewritten(
    probe: &Probe,
    model: &CanonicalCommandV1,
    writes: &[(usize, &'static [&'static str])],
    (effective, repository): (&GitConfig, &GitConfig),
) -> bool {
    let included = |key: &str| {
        key == "include.path" || (key.starts_with("includeif.") && key.ends_with(".path"))
    };
    // A configuration included for the branch a checkout leaves would apply to
    // the steps after it without having been probed.
    if writes.iter().any(|(_, hooks)| *hooks == CHECKOUT_HOOKS)
        && effective
            .keys()
            .any(|key| key.to_ascii_lowercase().starts_with("includeif.onbranch"))
    {
        return true;
    }
    if !effective.keys().any(|key| included(key))
        || !writes
            .iter()
            .any(|(index, hooks)| rewrites_files(model, *index, hooks))
    {
        return false;
    }
    // An include may name a file of the work tree, which such a step replaces.
    let Some(toplevel) = probe
        .text(&["rev-parse", "--show-toplevel"])
        .and_then(|toplevel| std::fs::canonicalize(toplevel).ok())
    else {
        return true;
    };
    effective.iter().any(|(key, values)| {
        included(key)
            && values.iter().any(|value| {
                let own = repository
                    .get(key)
                    .is_some_and(|values| values.contains(value));
                if own || value.starts_with('~') || Path::new(value).is_absolute() {
                    include_reaches_tree(value, &probe.home, &toplevel)
                } else {
                    outer_include_enters(value, &toplevel)
                }
            })
    })
}

/// Whether a step may replace or remove a tracked file while Git can still
/// read its configuration. A checkout that ends the command has read it all.
/// A `reset` or `restore` is a write here only in the forms that leave the
/// work tree alone (`index_only_reset`, `index_only_restore`).
fn rewrites_files(model: &CanonicalCommandV1, index: usize, hooks: &[&str]) -> bool {
    let words = &model.segments[index].arguments;
    let verb = words
        .first()
        .map(|verb| crate::command_compatibility::canonical_git_subcommand(verb));
    match verb {
        Some("add" | "branch" | "commit" | "reset" | "restore" | "tag") => false,
        Some("stash") => !matches!(words.get(1).map(String::as_str), Some("list" | "show")),
        _ => hooks != CHECKOUT_HOOKS || index + 1 < model.segments.len(),
    }
}

/// Whether a relative include of the user's or the system's configuration can
/// name a file of the work tree. Git resolves it beside the including file,
/// whose directory is not reported, so each one above the tree is tried.
fn outer_include_enters(value: &str, toplevel: &Path) -> bool {
    Path::new(value)
        .components()
        .any(|part| part == Component::ParentDir)
        || toplevel.ancestors().skip(1).any(|directory| {
            !super::super::git_hook_files::outside_checkout(&directory.join(value), toplevel)
        })
}

/// `external_off` and `textconv_off` are set only when every write in the
/// command is a `stash show` that keeps that driver from running.
pub(super) fn inert_with(
    effective: &GitConfig,
    repository: &GitConfig,
    external_off: bool,
    textconv_off: bool,
) -> bool {
    !super::super::git_remote_ops::pull::repository_lfs_program(repository)
        && !effective.iter().any(|(key, values)| {
            let enabled = values
                .iter()
                .any(|value| !super::super::git_remote_ops::pull::disabled(value));
            (key.starts_with("filter.")
                && (!super::super::git_remote_ops::pull::standard_lfs(key, values)
                    || repository.contains_key(key)))
                || key.starts_with("hook.")
                || key == "core.worktree"
                || key == "core.virtualfilesystem"
                || (key == "diff.external" && !external_off)
                || key == "extensions.partialclone"
                || (key.starts_with("diff.") && key.ends_with(".command") && !external_off)
                || (key.starts_with("diff.")
                    && key.ends_with(".textconv")
                    && !textconv_off
                    && !installer_textconv(key, values, repository))
                || (key.starts_with("trailer.")
                    && (key.ends_with(".command") || key.ends_with(".cmd")))
                || (key.starts_with("remote.") && key.ends_with(".promisor") && enabled)
                || (matches!(key.as_str(), "core.fsmonitor" | "submodule.recurse") && enabled)
        })
}

/// Every Git for Windows install sets `diff.astextplain.textconv` to its own
/// `astextplain` script in the system configuration, as the Git LFS installer
/// writes its filter; the Git reads beside these writes already accept that
/// exact pair (`git_config`). A repository that sets it itself, or any other
/// value, keeps the review.
fn installer_textconv(key: &str, values: &[String], repository: &GitConfig) -> bool {
    cfg!(windows)
        && key == "diff.astextplain.textconv"
        && !repository.contains_key(key)
        && values.iter().all(|value| value.trim() == "astextplain")
}

/// Whether every local write is a `stash show` whose flags keep the named
/// diff driver from running.
pub(super) fn diff_drivers_disarmed(
    model: &CanonicalCommandV1,
    writes: &[(usize, &'static [&'static str])],
    stashed: &[usize],
) -> (bool, bool) {
    if stashed.is_empty() || writes.iter().any(|(index, _)| !stashed.contains(index)) {
        return (false, false);
    }
    stashed
        .iter()
        .try_fold((true, true), |acc, index| {
            super::forms::show_diff_drivers_disarmed(&model.segments[*index])
                .map(|(external, textconv)| (acc.0 && external, acc.1 && textconv))
        })
        .unwrap_or((false, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(pairs: &[(&str, &str)]) -> GitConfig {
        let mut config = GitConfig::new();
        for (key, value) in pairs {
            config
                .entry((*key).to_string())
                .or_default()
                .push((*value).to_string());
        }
        config
    }

    #[test]
    fn only_the_git_for_windows_text_conversion_is_quiet() {
        let installer = config(&[("diff.astextplain.textconv", "astextplain")]);
        let empty = config(&[]);
        assert_eq!(inert_with(&installer, &empty, false, false), cfg!(windows));
        assert!(!inert_with(&installer, &installer, false, false));
        let other = config(&[("diff.astextplain.textconv", "astextplain; calc")]);
        assert!(!inert_with(&other, &empty, false, false));
        let renamed = config(&[("diff.pdf.textconv", "astextplain")]);
        assert!(!inert_with(&renamed, &empty, false, false));
    }
}
