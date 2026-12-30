//! Whether a search reaches another name of a credential file.

use std::path::Path;

#[cfg(unix)]
use super::search_args;

/// The most entries the hard-link scan reads before its review stays.
const MAX_LINK_SCAN_ENTRIES: usize = 20_000;

/// Whether a file below `root` that the search may open is another name of
/// a credential. Every such file is counted, ignored or not, and a scan that
/// cannot finish answers `true`, since only a finished scan proves no such
/// name is reached. An `rg` that lists names only, or whose globs leave a
/// file out, does not open it. The names compared are the credentials of
/// `cwd`, where the search runs, and of `session`, where the command starts.
#[cfg(unix)]
pub(super) fn reaches_linked_secret(
    root: &Path,
    cwd: &Path,
    session: &Path,
    home: Option<&str>,
    arguments: &[String],
    rg: bool,
) -> bool {
    use std::os::unix::fs::MetadataExt;
    let stop = crate::pretool::search_scope_budget::submission_walk_stop();
    let mut pending = vec![root.to_path_buf()];
    let mut linked = std::collections::HashSet::new();
    let mut entries = 0_usize;
    while let Some(directory) = pending.pop() {
        let Ok(listing) = std::fs::read_dir(&directory) else {
            return true;
        };
        for entry in listing {
            entries += 1;
            if entries > MAX_LINK_SCAN_ENTRIES
                || stop.is_some_and(|stop| std::time::Instant::now() >= stop)
            {
                return true;
            }
            let Ok(entry) = entry else {
                return true;
            };
            let Ok(kind) = entry.file_type() else {
                return true;
            };
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() {
                let Ok(metadata) = entry.metadata() else {
                    return true;
                };
                if metadata.nlink() >= 2
                    && (!rg || search_args::rg_opens(arguments, &entry.path(), root, cwd))
                {
                    linked.insert((metadata.dev(), metadata.ino()));
                }
            }
        }
    }
    let secret = |folder: &Path| {
        crate::shell_secret_read_links::any_linked_secret(
            &linked,
            Some(folder),
            home.map(Path::new),
        )
    };
    secret(cwd) || (session != cwd && secret(session))
}

#[cfg(not(unix))]
pub(super) fn reaches_linked_secret(
    _root: &Path,
    _cwd: &Path,
    _session: &Path,
    _home: Option<&str>,
    _arguments: &[String],
    _rg: bool,
) -> bool {
    false
}
