//! The launch's searches of a workspace, run ahead of it to learn whether
//! they would finish.

use super::git_folders::Counts;
use super::profiles::workspace_profile::links;
use std::collections::{BTreeMap, BTreeSet};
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

    /// The margin for a folder once refused for its size. How many entries it
    /// holds does not depend on how busy the machine is, so that keeps the
    /// margin every folder gets. How long a search takes does, so the search
    /// must finish in half the time.
    fn once_refused(self) -> Self {
        Self {
            time: self.time / 2,
            ..self.with_margin()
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

/// What a folder once refused for its size must fit to be taken again. One
/// slow search on a busy machine refuses a folder of any size, so the entry
/// limit is no lower than [`fit_bounds`] has it. A folder between the two
/// would be taken when new and, once refused, never again.
pub(crate) fn retry_bounds() -> Bounds {
    links::BOUNDS.once_refused()
}

/// What a search ahead of the launch says of a folder.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Fit {
    Fits,
    /// It holds too much, or something the box cannot take.
    Refused,
    /// The search ran out of time. A quieter machine may answer otherwise.
    Slow,
    /// The search stopped before it could tell the size, as when an entry
    /// could not be read.
    Unknown,
}

/// Whether every search the launch runs over `workspace` finishes within
/// `bounds` and under the launch's other limits, and the box can keep the
/// hooks of every repository nested in it.
pub(crate) fn workspace_fit(workspace: &Path, home: Option<&Path>, bounds: Bounds) -> Fit {
    let linked = crate::pretool::workspace_git_config::linked_git_dirs(workspace, home)
        .and_then(|(common, _)| common.parent().map(Path::to_path_buf));
    // The launch also lists the workspace and a linked worktree's shared
    // `.git` within one limit, so those two must fit it together.
    let together = |counts: &BTreeMap<PathBuf, Counts>| {
        let of = |root: &Path| {
            let root = std::fs::canonicalize(root).ok()?;
            counts.get(&root).copied()
        };
        linked.as_deref().is_none_or(|main| {
            of(workspace)
                .zip(of(main))
                .is_some_and(|(own, main)| own.all + main.in_git <= bounds.entries)
        })
    };
    let mut roots = vec![workspace];
    roots.extend(linked.as_deref());
    let serves = |nested: &BTreeSet<PathBuf>| {
        nested.iter().all(|repository| {
            crate::pretool::post_merge_hook::box_serves_repository(repository, workspace)
        })
    };
    let found = match links::found_within(&roots, bounds) {
        Ok(found) => found,
        Err(error) if error.reason_code == links::LINK_CHECK_SLOW_REASON_CODE => return Fit::Slow,
        Err(error) if error.reason_code == links::LINK_CHECK_BUDGET_REASON_CODE => {
            return Fit::Refused
        }
        Err(_) => return Fit::Unknown,
    };
    let fits = together(&found.counts)
        && serves(&found.nested)
        && (!cfg!(target_os = "linux")
            || roots
                .iter()
                .all(|root| super::workspace_linux::masks_fit(root)));
    if fits {
        Fit::Fits
    } else {
        Fit::Refused
    }
}

#[cfg(test)]
pub(crate) fn workspace_fits(workspace: &Path, home: Option<&Path>, bounds: Bounds) -> bool {
    workspace_fit(workspace, home, bounds) == Fit::Fits
}

#[cfg(test)]
mod tests {
    use super::{fit_bounds, links, retry_bounds, workspace_fit, workspace_fits, Bounds, Fit};

    /// Whether a folder of `files` files, once refused, is taken again when
    /// the launch itself takes twelve entries.
    fn taken_again(files: usize) -> bool {
        let folder = tempfile::tempdir().unwrap();
        for number in 0..files {
            std::fs::write(folder.path().join(format!("note-{number}.txt")), "x").unwrap();
        }
        workspace_fits(folder.path(), None, Bounds::of_entries(12).once_refused())
    }

    #[test]
    fn a_folder_refused_once_is_taken_again_at_the_size_a_new_one_is() {
        // Over half the launch's limit, and within the margin a new one gets.
        assert!(taken_again(8));
        assert_eq!(retry_bounds().entries, fit_bounds().entries);
    }

    #[test]
    fn a_linked_worktree_and_the_git_folder_it_shares_must_fit_together() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let (main, tree) = (root.join("main"), root.join("tree"));
        let admin = main.join(".git/worktrees/tree");
        std::fs::create_dir_all(&admin).unwrap();
        std::fs::create_dir(&tree).unwrap();
        std::fs::write(admin.join("commondir"), "../..\n").unwrap();
        let pointer = tree.join(".git");
        std::fs::write(admin.join("gitdir"), format!("{}\n", pointer.display())).unwrap();
        std::fs::write(&pointer, format!("gitdir: {}\n", admin.display())).unwrap();
        for number in 0..5 {
            std::fs::write(tree.join(format!("note-{number}.txt")), "x").unwrap();
        }
        std::fs::write(main.join("page.txt"), "x").unwrap();
        // Six entries in the worktree and four in the shared `.git`. The main
        // checkout's own file is in neither.
        let fits = |folder, entries| workspace_fits(folder, None, Bounds::of_entries(entries));
        assert!(fits(&tree, 10));
        assert!(!fits(&tree, 9));
        assert!(fits(&main, 6));
    }

    #[test]
    fn a_search_out_of_time_is_told_from_a_folder_with_too_many_entries() {
        let folder = tempfile::tempdir().unwrap();
        for number in 0..4 {
            std::fs::write(folder.path().join(format!("note-{number}.txt")), "x").unwrap();
        }
        let no_time = Bounds {
            time: std::time::Duration::ZERO,
            ..links::BOUNDS
        };
        assert_eq!(workspace_fit(folder.path(), None, no_time), Fit::Slow);
        let few = Bounds::of_entries(3);
        assert_eq!(workspace_fit(folder.path(), None, few), Fit::Refused);
        assert_eq!(workspace_fit(folder.path(), None, links::BOUNDS), Fit::Fits);
        // Too many entries stay too many however long the search took.
        let neither = Bounds {
            entries: 0,
            ..no_time
        };
        assert_eq!(workspace_fit(folder.path(), None, neither), Fit::Refused);
    }

    #[test]
    fn a_folder_refused_once_stays_out_near_the_limit_or_when_slow_to_search() {
        assert!(!taken_again(11));
        assert!(retry_bounds().entries < links::BOUNDS.entries);
        assert_eq!(retry_bounds().time, links::BOUNDS.time / 2);
    }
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
