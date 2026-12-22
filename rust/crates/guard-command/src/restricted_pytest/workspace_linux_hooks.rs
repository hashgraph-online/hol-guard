//! The mounts that keep a repository's `post-merge` and `post-checkout` hooks
//! from starting in the box: its own `/dev/null` cover where Git does not track the file, and
//! otherwise a stand-in hooks folder the box's Git configuration names.

use super::*;
use crate::pretool::post_merge_hook::{self, BoxHooks};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

/// The hooks Git starts in a work tree, without the withheld ones.
const HOOKS: &[&str] = &[
    "applypatch-msg",
    "pre-applypatch",
    "post-applypatch",
    "pre-commit",
    "pre-merge-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-commit",
    "pre-rebase",
    "pre-push",
    "pre-auto-gc",
    "post-rewrite",
    "reference-transaction",
    "post-index-change",
    "sendemail-validate",
    "fsmonitor-watchman",
    "push-to-checkout",
];

fn failed() -> RestrictedPytestError {
    unavailable("The workspace sandbox could not withhold this repository's post-merge and post-checkout hooks.")
}

fn write_new(path: &Path, mode: u32, bytes: &[u8]) -> Result<(), RestrictedPytestError> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .and_then(|mut file| file.write_all(bytes))
        .map_err(|_| failed())
}

fn bound(source: &Path, target: &Path) -> [String; 3] {
    [
        "--ro-bind".to_owned(),
        source.to_string_lossy().into_owned(),
        target.to_string_lossy().into_owned(),
    ]
}

/// The mounts for the workspace's own repository and each one nested in it.
/// `masked` names the files already hidden; a hidden configuration is not
/// copied back into view.
pub(super) fn hook_argv(
    workspace: &Path,
    nested: &[PathBuf],
    private_root: &Path,
    masked: &[PathBuf],
) -> Result<Vec<String>, RestrictedPytestError> {
    let mut argv = Vec::new();
    let repositories = std::iter::once(workspace).chain(nested.iter().map(PathBuf::as_path));
    for (index, repository) in repositories.enumerate() {
        match post_merge_hook::box_hooks(repository, workspace) {
            BoxHooks::AsConfigured(hidden) => {
                for hook in hidden {
                    argv.extend(bound(Path::new("/dev/null"), &hook));
                }
            }
            BoxHooks::Replaced { folder, configs } => argv.extend(stand_in(
                &private_root.join(format!("hooks-{index}")),
                folder.as_deref(),
                &configs,
                masked,
            )?),
        }
    }
    Ok(argv)
}

/// A hooks folder under `view` holding every hook of `folder` but the
/// withheld ones, and a copy of each configuration that names it.
fn stand_in(
    view: &Path,
    folder: Option<&Path>,
    configs: &[PathBuf],
    masked: &[PathBuf],
) -> Result<Vec<String>, RestrictedPytestError> {
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(view)
        .map_err(|_| failed())?;
    if let Some(folder) = folder {
        for name in HOOKS {
            let hook = folder.join(name);
            let runs = std::fs::metadata(&hook)
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0);
            if !runs {
                continue;
            }
            // The wrapper starts the hook under its own path, which scripts
            // such as Husky's read to find their neighbors.
            let quoted = hook.to_str().ok_or_else(failed)?.replace('\'', "'\\''");
            let script = format!("#!/bin/sh\nexec '{quoted}' \"$@\"\n");
            write_new(&view.join(name), 0o700, script.as_bytes())?;
        }
    }
    let mut argv = bound(view, view).to_vec();
    let named = view
        .to_str()
        .ok_or_else(failed)?
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let setting = format!("\n[core]\n\thooksPath = \"{named}\"\n");
    for (index, config) in configs.iter().enumerate() {
        let mut text = post_merge_hook::box_config(config)
            .map_err(|()| failed())?
            .ok_or_else(failed)?;
        if masked.iter().any(|path| config.starts_with(path)) {
            text.clear();
        }
        text.extend_from_slice(setting.as_bytes());
        let copy = view.with_extension(format!("config-{index}"));
        write_new(&copy, 0o600, &text)?;
        argv.extend(bound(&copy, config));
    }
    Ok(argv)
}

#[cfg(test)]
#[path = "workspace_linux_hooks_tests.rs"]
mod tests;
