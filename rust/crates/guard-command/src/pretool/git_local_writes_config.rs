//! The configuration a local write needs quiet, and the `stash show` flags
//! that keep a named diff driver from running.

use super::super::git_remote_config::GitConfig;
use crate::CanonicalCommandV1;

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

/// Whether a write may start a filter that downloads, as Git LFS does when a
/// checkout needs an object it lacks: the configuration defines a smudge or
/// process filter and some write puts files from history into the working
/// tree. `git add`, `git rm` and `git commit` only clean files into the
/// object store, and a clean filter fetches nothing.
pub(super) fn may_download(
    effective: &GitConfig,
    model: &CanonicalCommandV1,
    writes: &[(usize, &'static [&'static str])],
) -> bool {
    let downloads = effective.iter().any(|(key, values)| {
        key.starts_with("filter.")
            && (key.ends_with(".smudge") || key.ends_with(".process"))
            && values.iter().any(|value| !value.trim().is_empty())
    });
    downloads
        && writes.iter().any(|(index, _)| {
            !matches!(
                model.segments[*index].arguments.first().map(String::as_str),
                Some("add" | "rm" | "commit")
            )
        })
}
