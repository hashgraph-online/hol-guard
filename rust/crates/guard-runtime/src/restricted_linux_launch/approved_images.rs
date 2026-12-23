//! The programs a launch may run are the ones approval judged.

use super::plan::Result;
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

/// The kernel gives up on a chain this long, so a longer one never starts.
const LINK_LIMIT: usize = 40;

/// Every path a launch passes through to reach `path`'s program: the path
/// itself, then each link's target. A distribution venv goes through
/// `/usr/bin/python3` on its way to `/usr/bin/python3.12`.
pub(super) fn hops(path: &Path) -> Vec<PathBuf> {
    let mut hops = vec![path.to_path_buf()];
    while hops.len() <= LINK_LIMIT {
        let current = &hops[hops.len() - 1];
        let Ok(target) = std::fs::read_link(current) else {
            break;
        };
        let mut next = current.parent().map(Path::to_path_buf).unwrap_or_default();
        for part in target.components() {
            match part {
                Component::ParentDir => {
                    next.pop();
                }
                Component::CurDir => {}
                part => next.push(part),
            }
        }
        if hops.contains(&next) {
            break;
        }
        hops.push(next);
    }
    hops
}

/// Resolves every approved path. A link moved since approval resolves to a
/// program nothing judged, so the result has to be on the approved list too.
pub(super) fn resolve(
    allowed: &[PathBuf],
    canonical: impl Fn(&Path) -> Result<PathBuf>,
) -> Result<BTreeSet<PathBuf>> {
    allowed
        .iter()
        .map(|path| {
            let image = canonical(path)?;
            allowed
                .contains(&image)
                .then_some(image)
                .ok_or("An approved program changed after it was approved.")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn canonical(path: &Path) -> Result<PathBuf> {
        path.canonicalize().map_err(|_| "unresolved")
    }

    #[test]
    fn a_link_swapped_between_approval_and_preparation_stops_the_launch() {
        let base = tempfile::tempdir().unwrap();
        let top = base.path().canonicalize().unwrap();
        let [judged, other, link] = ["judged", "other", "link"].map(|name| top.join(name));
        std::fs::write(&judged, b"judged").unwrap();
        std::fs::write(&other, b"other").unwrap();
        symlink(&judged, &link).unwrap();
        let allowed = [link.clone(), judged.clone()];
        assert_eq!(
            resolve(&allowed, canonical),
            Ok(BTreeSet::from([judged.clone()]))
        );
        std::fs::remove_file(&link).unwrap();
        symlink(&other, &link).unwrap();
        assert!(resolve(&allowed, canonical).is_err());
    }
}
