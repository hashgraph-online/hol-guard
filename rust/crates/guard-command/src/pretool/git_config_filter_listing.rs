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
    inspect_listing(query, root, scope, deadline, &paths, 256 * 1024)
}

fn inspect_listing(
    query: &GitQuery<'_>,
    root: &Path,
    scope: Scope,
    deadline: Instant,
    paths: &[u8],
    split_threshold: usize,
) -> Option<bool> {
    if Instant::now() >= deadline {
        return None;
    }
    // Bound the fan-out to two independent batches. Small listings cost
    // less to inspect in one process. Never break a path across batches.
    let inspect = |chunk: &[u8]| inspect_paths(query, root, scope, deadline, chunk);
    if scope != Scope::Patch || paths.len() < split_threshold {
        return inspect(paths);
    }
    let middle = paths.len() / 2;
    let split = middle + paths[middle..].iter().position(|byte| *byte == 0)? + 1;
    let (left, right) = paths.split_at(split);
    std::thread::scope(|threads| {
        let first = threads.spawn(|| inspect(left));
        let second = inspect(right);
        let first = first.join().ok()?;
        if Instant::now() >= deadline {
            return None;
        }
        Some(first? && second?)
    })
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
        candidates.push(root.join(std::str::from_utf8(path).ok()?));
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
    std::thread::scope(|scope| {
        let attributes = scope
            .spawn(|| filters_unset_in(query, &covered, root, deadline, ATTRIBUTE_BATCH_BYTES));
        let nested = populated_gitlink(&candidates, deadline);
        let attributes = attributes.join().ok()?;
        match nested? {
            true => Some(false),
            false => attributes,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{inspect_listing, Instant, Path, Scope};
    use std::sync::{mpsc, Mutex};
    use std::time::Duration;

    #[test]
    fn a_filter_in_either_half_of_a_large_patch_listing_keeps_review() {
        let paths = b"first\0sample\0last\0";
        for filtered in [b"first".as_slice(), b"last", b"absent"] {
            let (send, receive) = mpsc::channel();
            let receive = Mutex::new(receive);
            let query = |args: &[&str], input: Option<Vec<u8>>, _: Option<&Path>| match args {
                ["check-attr", "-z", "--stdin", "filter"] => {
                    let input = input?;
                    assert!(input == b"first\0sample\0" || input == b"last\0");
                    if input.starts_with(b"first\0") {
                        receive
                            .lock()
                            .unwrap()
                            .recv_timeout(Duration::from_secs(4))
                            .ok()?;
                    } else {
                        send.send(()).ok()?;
                    }
                    let mut output = Vec::new();
                    for path in input.split(|b| *b == 0).filter(|p| !p.is_empty()) {
                        output.extend_from_slice(path);
                        output.extend_from_slice(b"\0filter\0");
                        output.extend_from_slice(if path == filtered {
                            b"demo\0"
                        } else {
                            b"unspecified\0"
                        });
                    }
                    Some(output)
                }
                _ => None,
            };
            let deadline = Instant::now() + Duration::from_secs(15);
            assert_eq!(
                inspect_listing(&query, Path::new("."), Scope::Patch, deadline, paths, 1),
                Some(filtered == b"absent")
            );
        }
    }
}
