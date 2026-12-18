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
        return inspect_paths(
            query,
            root,
            scope,
            deadline,
            &query(&listing, None, Some(root))?,
        );
    }
    // A patch can read ignored files. While Git walks the entire checkout,
    // check the paths it can already list from the index. The full listing
    // remains authoritative even if the index changes between queries.
    std::thread::scope(|threads| {
        let full = threads.spawn(|| query(&listing, None, Some(root)));
        let tracked = query(&["ls-files", "--cached", "-z"], None, Some(root))?;
        if !inspect_paths(query, root, scope, deadline, &tracked)? {
            return Some(false);
        }
        let all = full.join().ok()??;
        if Instant::now() >= deadline {
            return None;
        }
        inspect_paths(query, root, scope, deadline, remaining(&all, &tracked))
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

// Git normally prints other paths first. Only reuse complete path records:
// a tracked "file" cannot vouch for an untracked "sub/file".
fn remaining<'a>(all: &'a [u8], tracked: &[u8]) -> &'a [u8] {
    all.strip_suffix(tracked)
        .filter(|prefix| prefix.is_empty() || prefix.last() == Some(&0))
        .unwrap_or(all)
}

#[cfg(test)]
mod tests {
    use super::{inspect, remaining, Instant, Path, Scope};
    use std::sync::{mpsc, Mutex};
    use std::time::Duration;

    #[test]
    fn tracked_attributes_are_checked_while_git_lists_ignored_paths() {
        let (send, receive) = mpsc::channel();
        let receive = Mutex::new(receive);
        let deadline = Instant::now() + Duration::from_secs(5);
        let query = |args: &[&str], input: Option<Vec<u8>>, _: Option<&Path>| match args {
            ["ls-files", "--cached", "--others", "-z"] => {
                receive
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(4))
                    .ok()?;
                Some(b"ignored\0tracked\0".to_vec())
            }
            ["ls-files", "--cached", "-z"] => Some(b"tracked\0".to_vec()),
            ["check-attr", "-z", "--stdin", "filter"] => match input.as_deref()? {
                b"tracked\0" => {
                    send.send(()).ok()?;
                    Some(b"tracked\0filter\0unspecified\0".to_vec())
                }
                b"ignored\0" => Some(b"ignored\0filter\0demo\0".to_vec()),
                _ => None,
            },
            _ => None,
        };
        assert_eq!(
            inspect(&query, Path::new("."), Scope::Patch, deadline),
            Some(false)
        );
    }

    #[test]
    fn only_complete_checked_records_are_skipped() {
        let tracked = b"file\0other\0";
        assert!(remaining(tracked, tracked).is_empty());
        let all = b"ignored\0file\0other\0";
        assert_eq!(remaining(all, tracked), b"ignored\0");
        assert_eq!(remaining(all, b""), all);
        assert_eq!(remaining(all, b"stale\0"), all);
        let similar = b"sub/file\0other\0";
        assert_eq!(remaining(similar, tracked), similar);
    }
}
