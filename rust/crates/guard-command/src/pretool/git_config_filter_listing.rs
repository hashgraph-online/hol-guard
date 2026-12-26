use super::{filters_unset_in, populated_gitlink, GitQuery, Scope, ATTRIBUTE_BATCH_BYTES};
use std::path::Path;
use std::time::Instant;

pub(super) fn inspect(
    query: &GitQuery<'_>,
    root: &Path,
    scope: Scope,
    deadline: Instant,
) -> Option<bool> {
    let mut listing = vec!["ls-files", "--cached", "--others", "-z"];
    if scope != Scope::Patch {
        listing.push("--exclude-standard");
    }
    // A patch can read ignored files. Finish the full listing before any
    // attribute checks so a change during the walk is visible to Git.
    let paths = query(&listing, None, Some(root))?;
    inspect_paths(query, root, scope, deadline, &paths)
}

fn inspect_paths(
    query: &GitQuery<'_>,
    root: &Path,
    scope: Scope,
    deadline: Instant,
    paths: &[u8],
) -> Option<bool> {
    if paths.is_empty() {
        return Some(true);
    }
    if paths.last() != Some(&0) {
        return None;
    }
    // Untracked nested repositories and linked worktrees are listed as `dir/`.
    // Status reports them as one untracked entry and never descends into them,
    // so they cannot run filters. Tracked gitlinks (mode 160000) are listed
    // without a trailing slash and can make status inspect another repository,
    // whose filter configuration this proof does not cover.
    let mut covered = Vec::with_capacity(paths.len());
    let mut candidates = Vec::new();
    for path in paths
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
    {
        if path.ends_with(b"/") {
            if scope == Scope::Patch {
                return Some(false);
            }
            continue;
        }
        candidates.push(std::str::from_utf8(path).ok()?);
        covered.extend_from_slice(path);
        covered.push(0);
    }
    if covered.is_empty() {
        return Some(true);
    }
    // The attribute query and the populated-gitlink check read the same
    // listing and answer on their own, so the file checks run while Git
    // reports attributes. Together they used to take more than a hook's
    // whole budget in a checkout of a few tens of thousands of files.
    std::thread::scope(|threads| {
        let attributes = threads
            .spawn(|| filters_unset_in(query, &covered, root, deadline, ATTRIBUTE_BATCH_BYTES));
        let check =
            |batch: &[&str]| populated_gitlink(batch.iter().map(|path| root.join(path)), deadline);
        let nested = if scope == Scope::Patch && candidates.len() >= 4096 {
            both_halves(&candidates, check)
        } else {
            check(&candidates)
        };
        let attributes = attributes.join().ok()?;
        if Instant::now() >= deadline {
            return None;
        }
        match nested? {
            true => Some(false),
            false => attributes,
        }
    })
}

// Only filesystem checks run in two batches. Keep the complete path list
// together for Git so both halves use the same attribute rules.
fn both_halves<T: Sync>(
    paths: &[T],
    contains_nested: impl Fn(&[T]) -> Option<bool> + Sync,
) -> Option<bool> {
    let (left, right) = paths.split_at(paths.len() / 2);
    std::thread::scope(|threads| {
        let first = threads.spawn(|| contains_nested(left));
        let second = contains_nested(right);
        let first = first.join().ok()??;
        Some(first || second?)
    })
}

#[cfg(test)]
mod tests {
    use super::both_halves;
    use std::sync::{mpsc, Mutex};
    use std::time::Duration;

    #[test]
    fn both_directory_batches_run_together_and_must_clear() {
        for (nested, expected) in [(1, Some(true)), (5, Some(true)), (0, Some(false))] {
            let (send, receive) = mpsc::channel();
            let receive = Mutex::new(receive);
            let found = both_halves(&[1, 2, 3, 4, 5], |batch| {
                if batch == [1, 2] {
                    receive
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(4))
                        .ok()?;
                } else {
                    assert_eq!(batch, [3, 4, 5]);
                    send.send(()).ok()?;
                }
                Some(batch.contains(&nested))
            });
            assert_eq!(found, expected);
        }
        for expired in [1, 2] {
            assert_eq!(
                both_halves(&[1, 2], |batch| (!batch.contains(&expired))
                    .then_some(false)),
                None
            );
        }
    }
}
