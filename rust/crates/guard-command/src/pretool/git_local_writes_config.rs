//! The configuration a local write needs quiet, and the `stash show` flags
//! that keep a named diff driver from running.

use super::super::git_remote_config::GitConfig;
use super::super::git_remote_ops::include_reaches_tree;
use super::super::git_session_probe::Probe;
use super::hooks::CHECKOUT_HOOKS;
use crate::CanonicalCommandV1;
use std::path::{Path, PathBuf};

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
    if !writes
        .iter()
        .any(|(index, hooks)| rewrites_files(model, *index, hooks))
    {
        return false;
    }
    // Such a step replaces a configuration file that is part of the work tree.
    let Some(toplevel) = probe
        .text(&["rev-parse", "--show-toplevel"])
        .and_then(|toplevel| std::fs::canonicalize(toplevel).ok())
    else {
        return true;
    };
    let enters = |path: &Path| !super::super::git_hook_files::outside_checkout(path, &toplevel);
    // The user's own configuration, also where a link keeps it in a project.
    if enters(&probe.home.join(".gitconfig"))
        || enters(
            &probe
                .default_global_attributes_path()
                .with_file_name("config"),
        )
    {
        return true;
    }
    if !effective.keys().any(|key| included(key)) {
        return false;
    }
    let Some(includes) = includes(probe, &toplevel, included) else {
        return true;
    };
    includes.iter().any(|(key, value, directory)| {
        if value.starts_with('~') || Path::new(value).is_absolute() {
            return include_reaches_tree(value, &probe.home, &toplevel);
        }
        repository
            .get(key)
            .is_some_and(|values| values.contains(value))
            || enters(&directory.join(value))
    })
}

/// Every include Git applies or could apply, as its key, its value and the
/// directory of the file that holds it, which a relative value starts from.
fn includes(
    probe: &Probe,
    toplevel: &Path,
    included: impl Fn(&str) -> bool,
) -> Option<Vec<(String, String, PathBuf)>> {
    let listing = probe.output(&[
        "--no-pager",
        "config",
        "--includes",
        "--show-origin",
        "--null",
        "--list",
    ])?;
    let mut records = std::str::from_utf8(&listing).ok()?.split_terminator('\0');
    let mut found = Vec::new();
    while let Some(origin) = records.next() {
        let (key, value) = records.next()?.split_once('\n').unwrap_or_default();
        let key = key.to_ascii_lowercase();
        if included(&key) {
            let holder = toplevel.join(origin.strip_prefix("file:")?);
            found.push((key, value.to_owned(), holder.parent()?.to_path_buf()));
        }
    }
    Some(found)
}

/// Whether a step may replace or remove a tracked file while Git can still
/// read its configuration. A checkout that ends the command has read it all,
/// unless a step before it may still run beside it.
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
        _ => {
            hooks != CHECKOUT_HOOKS
                || index + 1 < model.segments.len()
                || !(1..model.segments.len()).all(|next| {
                    super::super::worktree_add::separator_between(model, next - 1, next)
                        .is_some_and(|gap| matches!(gap.trim(), "&&" | ";"))
                })
        }
    }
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
