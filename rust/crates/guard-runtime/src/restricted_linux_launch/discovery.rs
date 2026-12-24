//! Which folders a launch indexes, and which of them offer libraries to map.
use super::paths::{walk as index, Candidates, Grant};
use super::BoundaryResult as Result;
use guard_command::restricted_pytest::venv_record::VenvRecords;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// Entries one discovery walk may visit.
pub(super) const ENTRY_LIMIT: usize = 240_000;
/// The most entries one subtree of a system folder may hold and still be granted. Vendor trees
/// such as an SDK or a language toolkit are far past it; the libraries a program loads are not.
pub(super) const SYSTEM_SUBTREE_LIMIT: usize = 40_000;

/// Walks that may run at the same time. A request can name any number of read-only folders.
const WALKERS: usize = 8;

/// One folder to index. `lenient_depth` is how many folders down an oversize subtree is dropped
/// instead of failing the run; 0 grants everything or fails.
#[derive(Debug, PartialEq)]
pub(super) struct Walk {
    pub(super) root: PathBuf,
    pub(super) lenient_depth: usize,
}

/// The walks for `roots`, shallowest first, without a folder that another walk already covers.
///
/// A system folder drops an oversize subtree. So does a runtime folder that only holds system
/// folders (`/usr/local` above `/usr/local/lib`), one level further down.
pub(super) fn walks(
    mut roots: Vec<PathBuf>,
    workspace: &Path,
    system_roots: &[PathBuf],
) -> Vec<Walk> {
    roots.sort_by_key(|path| (path.components().count(), path.clone()));
    let mut walks: Vec<Walk> = Vec::new();
    for root in roots {
        if root.starts_with(workspace) || walks.iter().any(|walk| root.starts_with(&walk.root)) {
            continue;
        }
        let lenient_depth = if system_roots.contains(&root) {
            1
        } else if holds_system_folder(&root, system_roots) {
            2
        } else {
            0
        };
        walks.push(Walk {
            root,
            lenient_depth,
        });
    }
    walks
}

/// Runs the walks side by side, at most `WALKERS` at a time, and returns the results in the order
/// of `walks`. On a cold disk a walk mostly waits for reads, so one after another they could spend
/// the whole launch deadline. Each walk keeps its own entry limit and the shared deadline; the
/// first failure in order wins. All of them share `records`, so the bounds on verified package
/// files hold for the launch, not for each thread.
pub(super) fn collect(
    walks: &[Walk],
    required: &[PathBuf],
    records: &Mutex<VenvRecords>,
    deadline: Instant,
) -> Result<Vec<(Vec<Grant>, Candidates)>> {
    let next = AtomicUsize::new(0);
    let run = || {
        let mut found = Vec::new();
        loop {
            let at = next.fetch_add(1, Ordering::Relaxed);
            let Some(walk) = walks.get(at) else {
                return found;
            };
            found.push((at, collect_one(walk, required, records, deadline)));
        }
    };
    let mut found = std::thread::scope(|scope| {
        // This thread walks too, so a thread that cannot start only costs time.
        let helpers: Vec<_> = (1..walks.len().min(WALKERS))
            .filter_map(|_| std::thread::Builder::new().spawn_scoped(scope, run).ok())
            .collect();
        let mut found = run();
        for helper in helpers {
            found.extend(
                helper
                    .join()
                    .map_err(|_| "Linux workspace could not be indexed safely.")?,
            );
        }
        Ok::<_, &'static str>(found)
    })?;
    found.sort_by_key(|(at, _)| *at);
    found.into_iter().map(|(_, result)| result).collect()
}

fn collect_one(
    walk: &Walk,
    required: &[PathBuf],
    records: &Mutex<VenvRecords>,
    deadline: Instant,
) -> Result<(Vec<Grant>, Candidates)> {
    // A walk that grants everything or fails drops no subtree, so it needs no required path.
    let (unit_limit, required) = if walk.lenient_depth == 0 {
        (ENTRY_LIMIT, &[][..])
    } else {
        (SYSTEM_SUBTREE_LIMIT, required)
    };
    index(
        &walk.root,
        ENTRY_LIMIT,
        deadline,
        walk.lenient_depth,
        unit_limit,
        required,
        records,
    )
}

/// The folders whose native modules a run may map without a program naming them.
///
/// A program in `/usr/local/bin` has `/usr/local` as its runtime folder, next to every other
/// product installed there. Its own modules are in the library folders, so only those offer
/// modules; hashing an unrelated toolkit spends the launch deadline and the mapping budget. A
/// library that an approved program or module links against is still mapped wherever it is.
pub(super) fn module_roots(runtime_roots: &[PathBuf], system_roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for root in runtime_roots {
        if holds_system_folder(root, system_roots) {
            found.extend(
                ["lib", "lib64"]
                    .iter()
                    .filter_map(|name| root.join(name).canonicalize().ok())
                    // A link out of the prefix would widen what is offered.
                    .filter(|path| path.starts_with(root)),
            );
        } else {
            found.push(root.clone());
        }
    }
    found.dedup();
    found
}

/// The packages a linked worktree borrows from its main checkout, among the read-only folders of
/// a run. Their native modules load as those of the workspace's own packages do; no other
/// read-only folder offers one.
pub(super) fn borrowed_packages(read_only_roots: &[PathBuf]) -> Vec<PathBuf> {
    read_only_roots
        .iter()
        .filter_map(|root| root.canonicalize().ok())
        .filter(|root| root.ends_with("node_modules"))
        .collect()
}

fn holds_system_folder(root: &Path, system_roots: &[PathBuf]) -> bool {
    system_roots
        .iter()
        .any(|path| path != root && path.starts_with(root))
}

#[cfg(test)]
#[path = "discovery_tests.rs"]
mod tests;
