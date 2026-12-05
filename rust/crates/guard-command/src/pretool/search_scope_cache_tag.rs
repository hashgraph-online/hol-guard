//! Cache directories a names-only walk passes over.
//!
//! The Cache Directory Tagging specification marks a directory whose contents
//! a tool can regenerate with a `CACHEDIR.TAG` file that starts with a fixed
//! signature. Cargo writes one at the top of every `target` directory, and uv,
//! pytest, Ruff and mypy write one in the virtual environments and caches they
//! create. A built project easily holds more entries below those directories
//! than the entry budget of a walk, so a names-only listing of the project's
//! root went to review in any checkout that had been built once.
//!
//! Only a walk that proves a listing passes over such a directory. A listing
//! prints names and opens nothing, so a file inside the cache can at most be
//! named; reading it stays behind the file-read proof. A content walk never
//! consults this module and still reaches every file the search would read.
//!
//! A tag is a claim the directory makes about itself, and a checkout can carry
//! one it was cloned with. Passing over the directory therefore also requires
//! a bounded scan of it to find no link that leaves the walked root for a
//! directory or a sensitive file: the walk itself would have refused such a
//! link, and a skipped subtree must not hide one. A cache too large to scan
//! within the bound is walked like any other directory.

use std::io::Read;
use std::path::Path;

const TAG_NAME: &str = "CACHEDIR.TAG";
pub(super) const SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// Entries the link scan of one tagged directory may visit before it gives up.
const SCAN_ENTRIES: usize = 200_000;
/// Depth below the tagged directory the link scan descends to.
const SCAN_DEPTH: usize = 48;

/// Whether a walk below `root` may pass over `directory`: it holds a regular
/// `CACHEDIR.TAG` file that starts with the specification's signature, and no
/// link below it leaves `root` for a directory or a sensitive file. A link
/// named `CACHEDIR.TAG`, or a tag with any other first bytes, does not count.
/// The scan reads the whole directory rather than the walk's bounded listing,
/// so a cache too large for that listing to reach its tag is still recognized,
/// and the name must match exactly even on a case-insensitive volume.
pub(super) fn tagged_cache_directory(directory: &Path, root: &Path, home: Option<&str>) -> bool {
    let Ok(root) = std::fs::canonicalize(root) else {
        return false;
    };
    scan(directory, &root, home) == Some(true) && starts_with_signature(&directory.join(TAG_NAME))
}

/// Scans below `directory` and answers whether its own entries include a
/// regular file named exactly `CACHEDIR.TAG`, or `None` when some link below
/// it leaves `root` other than for a regular file that is not sensitive. A
/// link that cannot be resolved, an unreadable directory, or a scan past its
/// bound also give `None`.
fn scan(directory: &Path, root: &Path, home: Option<&str>) -> Option<bool> {
    let mut tag = false;
    let mut pending = vec![(directory.to_path_buf(), 0_usize)];
    let mut visited = 0_usize;
    while let Some((path, depth)) = pending.pop() {
        if depth > SCAN_DEPTH {
            return None;
        }
        let entries = std::fs::read_dir(&path).ok()?;
        for entry in entries {
            visited += 1;
            if visited > SCAN_ENTRIES {
                return None;
            }
            let entry = entry.ok()?;
            let file_type = entry.file_type().ok()?;
            let child = entry.path();
            if file_type.is_dir() {
                pending.push((child, depth + 1));
            } else if file_type.is_symlink() {
                if !link_stays_inside(&child, root, home) {
                    return None;
                }
            } else if depth == 0 && file_type.is_file() && entry.file_name() == TAG_NAME {
                tag = true;
            }
        }
    }
    Some(tag)
}

fn link_stays_inside(link: &Path, root: &Path, home: Option<&str>) -> bool {
    let Ok(target) = std::fs::canonicalize(link) else {
        return false;
    };
    if target.starts_with(root) {
        return true;
    }
    std::fs::metadata(&target).is_ok_and(|metadata| metadata.is_file())
        && !super::search_scope_walk::sensitive_scope_file(&target, home)
        && !super::search_scope_walk::sensitive_scope_file(link, home)
}

fn starts_with_signature(path: &Path) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !metadata.file_type().is_file() {
        return false;
    }
    let mut prefix = [0_u8; SIGNATURE.len()];
    std::fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut prefix))
        .is_ok()
        && prefix == SIGNATURE
}

#[cfg(test)]
#[path = "search_scope_cache_tag_tests.rs"]
mod tests;
