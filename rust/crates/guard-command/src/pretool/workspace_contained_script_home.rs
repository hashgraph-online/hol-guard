//! A script in a hidden tool folder of the home directory, such as the check an
//! agent skill ships at `~/.agents/skills/<skill>/scripts/check.py`.
//!
//! The read rules already let an agent print such a file: the skill-script
//! rule for a harness skill tree, and for any other tool folder the screen
//! that wants one hidden folder directly below home, no credential store at
//! any depth, and no name a secret is conventionally written under. Running it in the sandbox reads the same
//! bytes, so this grant follows that screen instead of refusing every hidden
//! component. Everything else about the grant is the scratch-script rule: one
//! plain file, never a link, never a directory, and source that needs neither
//! the network nor a credential store.

use std::path::{Component, Path, PathBuf};

use super::{same_location, MAX_SCRIPT_BYTES};

/// The canonical file of a home tool-folder script the sandbox may read.
pub(super) fn home_tool_script(operand: &str, workspace: &Path) -> Option<PathBuf> {
    home_tool_script_within(operand, workspace, &homes())
}

/// The session home the decision was handed, the process `HOME` and the
/// account home, canonical. A resident runtime decides with its own process
/// environment, so the session's home arrives through the hook context; the
/// launcher runs in the session itself and sees it as its own `HOME`.
fn homes() -> Vec<PathBuf> {
    let process = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute());
    SESSION_HOME
        .with(|home| home.borrow().clone())
        .into_iter()
        .chain(process)
        .filter_map(|path| path.canonicalize().ok())
        .chain(account_home())
        .collect()
}

std::thread_local! {
    static SESSION_HOME: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Holds the hook context's home for the decision on this thread, and clears
/// it again when dropped.
pub(in crate::pretool) struct SessionHome(Option<PathBuf>);

impl SessionHome {
    pub(in crate::pretool) fn enter(home: Option<&str>) -> Self {
        let home = home.map(PathBuf::from).filter(|path| path.is_absolute());
        Self(SESSION_HOME.with(|slot| slot.replace(home)))
    }
}

/// Runs `run` with `home` as the session home, the way the decision did, so
/// the sandbox plan and the plan check grant the same home tool scripts.
pub(crate) fn with_session_home<T>(home: Option<&Path>, run: impl FnOnce() -> T) -> T {
    let _home = SessionHome::enter(home.and_then(Path::to_str));
    run()
}

/// The home the decision on this thread was made for.
pub(crate) fn session_home() -> Option<PathBuf> {
    SESSION_HOME.with(|slot| slot.borrow().clone())
}

impl Drop for SessionHome {
    fn drop(&mut self) {
        let previous = self.0.take();
        SESSION_HOME.with(|slot| *slot.borrow_mut() = previous);
    }
}

#[cfg(unix)]
fn account_home() -> Option<PathBuf> {
    crate::workspace_roots::host_home_directory()
}

/// The account lookup is a passwd read; elsewhere only the process home counts.
#[cfg(not(unix))]
fn account_home() -> Option<PathBuf> {
    None
}

pub(super) fn home_tool_script_within(
    operand: &str,
    workspace: &Path,
    homes: &[PathBuf],
) -> Option<PathBuf> {
    if operand.contains(['$', '~', '`', '*', '?', '[', '\\', '\n']) {
        return None;
    }
    let lexical = Path::new(operand);
    if !lexical.is_absolute()
        || lexical.starts_with(workspace)
        || lexical
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return None;
    }
    // The leaf itself may not be a link: a swap after the check would point
    // the grant's name at another file.
    let metadata = std::fs::symlink_metadata(lexical).ok()?;
    if !metadata.file_type().is_file() || metadata.len() > MAX_SCRIPT_BYTES {
        return None;
    }
    let canonical = std::fs::canonicalize(lexical).ok()?;
    if canonical.starts_with(workspace) || !same_location(lexical, &canonical) {
        return None;
    }
    // A home at the filesystem root or one level below it would make every
    // top-level hidden folder of the machine a "tool folder".
    // Each home that holds the file is tried in full: a process home inside
    // a tool folder must not hide the account home the file qualifies under.
    homes
        .iter()
        .filter(|home| home.components().count() > 2 && canonical.starts_with(home))
        .find_map(|home| {
            // Only the folder directly below home is hidden: a hidden name deeper in
            // the tree, or a hidden file, keeps its review.
            let mut names = canonical
                .strip_prefix(home)
                .ok()?
                .components()
                .map(|component| match component {
                    Component::Normal(name) => name.to_str(),
                    _ => None,
                });
            let first = names.next()??;
            if !first.starts_with('.')
                || names.any(|name| name.is_none_or(|name| name.starts_with('.')))
            {
                return None;
            }
            // The skill-script rule answers a harness skill tree, which the general
            // hidden-folder screen leaves to it; the screen answers every other tool
            // folder.
            let home_text = home.to_str()?;
            let screened = crate::pretool::read_paths::agent_skill_script(
                &canonical,
                Some(home_text),
            )
                || crate::pretool::read_paths::hidden_listing::resolved_home_hidden_content_read(
                    &canonical,
                    Some(home_text),
                );
            let secret = [operand, canonical.to_str()?].into_iter().any(|path| {
                crate::secret_path_probe::is_request_secret_path(path, Some(workspace), Some(home))
            });
            (screened && !secret).then(|| canonical.clone())
        })
}

#[cfg(all(test, unix))]
#[path = "workspace_contained_script_home_tests.rs"]
mod tests;
