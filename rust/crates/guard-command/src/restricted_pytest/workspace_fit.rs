//! The launch's searches of a workspace, run ahead of it to learn whether
//! they would finish.

use super::profiles::workspace_profile::links;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The bounds one search runs within.
#[derive(Clone, Copy)]
pub(crate) struct Bounds {
    pub(in crate::restricted_pytest) entries: usize,
    pub(in crate::restricted_pytest) time: Duration,
}

impl Bounds {
    pub(in crate::restricted_pytest) fn with_margin(self) -> Self {
        Self {
            entries: self.entries / 4 * 3,
            time: self.time / 4 * 3,
        }
    }

    #[cfg(test)]
    pub(in crate::restricted_pytest) fn of_entries(entries: usize) -> Self {
        Self {
            entries,
            ..links::BOUNDS
        }
    }
}

/// Three quarters of the launch's entry limit and of its time, so a folder
/// that grows a little or a busier machine does not turn a yes into a refusal.
pub(crate) fn fit_bounds() -> Bounds {
    #[cfg(test)]
    if let Some(bounds) = test_bounds::current() {
        return bounds;
    }
    links::BOUNDS.with_margin()
}

/// Half of the launch's limits: a folder once refused for its size is taken
/// again only when it is clearly smaller, so it is not refused over and over.
pub(crate) fn shrunk_bounds() -> Bounds {
    let Bounds { entries, time } = links::BOUNDS;
    Bounds {
        entries: entries / 2,
        time: time / 2,
    }
}

/// Whether every search the launch runs over `workspace` finishes within
/// `bounds` and under the launch's other limits, and the box can keep the
/// hooks of every repository nested in it.
pub(crate) fn workspace_fits(workspace: &Path, home: Option<&Path>, bounds: Bounds) -> bool {
    let linked = crate::pretool::workspace_git_config::linked_git_dirs(workspace, home)
        .and_then(|(common, _)| common.parent().map(Path::to_path_buf));
    let mut roots = vec![workspace];
    roots.extend(linked.as_deref());
    let serves = |nested: std::collections::BTreeSet<PathBuf>| {
        nested.iter().all(|repository| {
            crate::pretool::post_merge_hook::box_serves_repository(repository, workspace)
        })
    };
    links::nested_repositories_within(&roots, bounds).is_ok_and(serves)
        && (!cfg!(target_os = "linux")
            || roots
                .iter()
                .all(|root| super::workspace_linux::masks_fit(root)))
}

#[cfg(test)]
pub(crate) mod test_bounds {
    use super::Bounds;
    use std::cell::Cell;

    thread_local! {
        static CURRENT: Cell<Option<Bounds>> = const { Cell::new(None) };
    }

    pub(super) fn current() -> Option<Bounds> {
        CURRENT.with(Cell::get)
    }

    /// Run `body` with searches started on this thread limited to `entries`.
    pub(crate) fn limited<T>(entries: usize, body: impl FnOnce() -> T) -> T {
        CURRENT.with(|current| current.set(Some(Bounds::of_entries(entries))));
        let value = body();
        CURRENT.with(|current| current.set(None));
        value
    }
}
