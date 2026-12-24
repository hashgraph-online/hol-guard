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
//! A package manager's `node_modules` is regenerated the same way, from the
//! `package.json` beside it, but npm, pnpm and Yarn write no tag. A web
//! project's dependencies alone hold more than one hundred thousand entries,
//! so a `Glob` of the project's own sources went to review in any project
//! that had been installed once. A `node_modules` folder whose parent holds a
//! `package.json` is passed over on the same terms as a tagged directory.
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
use std::time::Instant;

const TAG_NAME: &str = "CACHEDIR.TAG";
pub(super) const SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// Entries the link scan of one tagged directory may visit before it gives up.
/// A large web application installs about two hundred thousand; the walk's
/// clock is what bounds the time a scan may take.
const SCAN_ENTRIES: usize = 400_000;
/// Depth below the tagged directory the link scan descends to.
const SCAN_DEPTH: usize = 48;
/// Folders outside a borrowed directory its scan may enter through links.
const MAX_ENTERED_FOLDERS: usize = 512;
/// Entries the link scan visits between two reads of the walk's clock.
const CLOCK_STRIDE: usize = 1024;

/// Whether a walk below `root` may pass over `directory`: it holds a regular
/// `CACHEDIR.TAG` file that starts with the specification's signature, and no
/// link below it leaves `root` for a directory or a sensitive file. A link
/// named `CACHEDIR.TAG`, or a tag with any other first bytes, does not count.
/// The scan reads the whole directory rather than the walk's bounded listing,
/// so a cache too large for that listing to reach its tag is still recognized,
/// and the name must match exactly even on a case-insensitive volume.
///
/// A `node_modules` folder beside a `package.json` passes on the same link
/// scan without a tag. The scan stops at the walk's own `stop` time, and a
/// directory it could not finish by then is walked like any other.
pub(super) fn tagged_cache_directory(
    directory: &Path,
    root: &Path,
    home: Option<&str>,
    stop: Option<Instant>,
) -> bool {
    regenerable(directory, root, home, stop, false)
}

fn regenerable(
    directory: &Path,
    root: &Path,
    home: Option<&str>,
    stop: Option<Instant>,
    borrowed: bool,
) -> bool {
    let Ok(root) = std::fs::canonicalize(root) else {
        return false;
    };
    match scan(directory, &root, home, stop, borrowed) {
        Some((tagged, dependency_links_clear)) => {
            (tagged && starts_with_signature(&directory.join(TAG_NAME)))
                || (dependency_links_clear && dependency_directory(directory))
        }
        None => false,
    }
}

/// Whether `link` borrows a regenerable directory of the same name from
/// another checkout, `target`, so a listing passes over it on the terms it
/// passes over one inside the project.
///
/// A worktree seldom installs its own dependencies: `node_modules` is a link
/// to the main checkout's, which holds more entries than a listing walk may
/// inspect. The scan of the target is the same one, held to `root`, the
/// checkout the target belongs to, so a link below it that leaves that
/// checkout for a directory keeps the listing on review. The walk never visits
/// the rest of that checkout, so the scan also enters each folder of it that a
/// link below the target names, such as a workspace package. A target whose
/// own path is sensitive is never passed over, whatever tag it holds.
pub(super) fn borrowed_cache_directory(
    link: &Path,
    target: &Path,
    root: &Path,
    home: Option<&str>,
) -> bool {
    link.file_name().is_some()
        && link.file_name() == target.file_name()
        && target != root
        && target.starts_with(root)
        && guard_secure_fs::sensitive_path_family(target).is_none()
        && !guard_secure_fs::credential_named_path(target)
        && regenerable(
            target,
            root,
            home,
            super::search_scope_budget::submission_walk_stop(),
            true,
        )
}

/// [`borrowed_cache_directory`] for a project that is not a worktree of the
/// checkout it borrows from: only `node_modules` beside its `package.json`,
/// in a project below the home directory, and no link may leave that project.
pub(super) fn borrowed_dependencies(link: &Path, target: &Path, home: Option<&str>) -> bool {
    let (Some(project), Some(canonical_home)) = (
        target.parent(),
        home.and_then(|home| std::fs::canonicalize(home).ok()),
    ) else {
        return false;
    };
    project != canonical_home
        && project.starts_with(&canonical_home)
        && dependency_directory(target)
        && borrowed_cache_directory(link, target, project, home)
}

/// Whether `directory` is where a package manager installs a project's
/// dependencies: a real folder named exactly `node_modules` whose parent
/// holds a regular `package.json`.
fn dependency_directory(directory: &Path) -> bool {
    directory
        .file_name()
        .is_some_and(|name| name == "node_modules")
        && std::fs::symlink_metadata(directory).is_ok_and(|metadata| metadata.is_dir())
        && directory.parent().is_some_and(|parent| {
            std::fs::symlink_metadata(parent.join("package.json"))
                .is_ok_and(|metadata| metadata.is_file())
        })
}

/// Scans below `directory` and answers whether its own entries include a
/// regular file named exactly `CACHEDIR.TAG`, or `None` when some link below
/// it leaves `root` other than for a regular file that is not sensitive. A
/// link that cannot be resolved, an unreadable directory, or a scan past its
/// bound or its `stop` time also give `None`. The second result rejects
/// sensitive in-root link names for implicit dependency caches.
///
/// A `borrowed` directory's scan also enters the folders of `root` outside it
/// that its links name, each once and on the same budget, and there gives
/// `None` for a sensitive file name that no installed package holds. The clock
/// is read before the first entry too, so a scan asked for after the stop
/// costs nothing however many links ask.
fn scan(
    directory: &Path,
    root: &Path,
    home: Option<&str>,
    stop: Option<Instant>,
    borrowed: bool,
) -> Option<(bool, bool)> {
    let expired = || stop.is_some_and(|stop| Instant::now() >= stop);
    if expired() {
        return None;
    }
    let mut tag = false;
    let mut dependency_links_clear = true;
    let mut entered = vec![std::fs::canonicalize(directory).ok()?];
    let mut pending = vec![(directory.to_path_buf(), 0_usize, false)];
    let mut visited = 0_usize;
    while let Some((path, depth, outside)) = pending.pop() {
        if depth > SCAN_DEPTH {
            return None;
        }
        let entries = std::fs::read_dir(&path).ok()?;
        for entry in entries {
            visited += 1;
            if visited > SCAN_ENTRIES || (visited % CLOCK_STRIDE == 0 && expired()) {
                return None;
            }
            let entry = entry.ok()?;
            let file_type = entry.file_type().ok()?;
            let child = entry.path();
            if file_type.is_dir() {
                let installed = entry.file_name() == "node_modules";
                pending.push((child, depth + 1, outside && !installed));
            } else if file_type.is_symlink() {
                dependency_links_clear &= link_proof(&child, root, home)?;
                let target = std::fs::canonicalize(&child).ok()?;
                if borrowed
                    && target.is_dir()
                    && !entered.iter().any(|folder| target.starts_with(folder))
                {
                    if entered.len() > MAX_ENTERED_FOLDERS {
                        return None;
                    }
                    entered.push(target.clone());
                    pending.push((target, 1, true));
                }
            } else if outside && super::search_scope_walk::sensitive_scope_file(&child, home) {
                return None;
            } else if depth == 0 && file_type.is_file() && entry.file_name() == TAG_NAME {
                tag = true;
            }
        }
    }
    Some((tag, dependency_links_clear))
}

/// A failure refuses both shortcuts. A false result retains the legacy
/// explicit cache behavior only; an implicit cache takes the ordinary walk.
fn link_proof(link: &Path, root: &Path, home: Option<&str>) -> Option<bool> {
    let target = std::fs::canonicalize(link).ok()?;
    if target.starts_with(root) {
        let sensitive_name = |path: &Path| {
            guard_secure_fs::sensitive_path_family(path).is_some()
                || guard_secure_fs::credential_named_path(path)
        };
        return Some(!sensitive_name(link) && !sensitive_name(&target));
    }
    (std::fs::metadata(&target).is_ok_and(|metadata| metadata.is_file())
        && !super::search_scope_walk::sensitive_scope_file(&target, home)
        && !super::search_scope_walk::sensitive_scope_file(link, home))
    .then_some(true)
}

/// Whether a link out of the walked root can only ever contribute its own
/// name to a names-only listing.
///
/// A listing names paths it reaches, so a link to a directory is what lets one
/// out: walking it would spell out entries that live outside the root. A link
/// whose target is a regular file reaches no entries at all, so the only name
/// it can produce is the link's own, which is inside the root already. Every
/// Python project has one: `.venv/bin/python` points at the base interpreter,
/// and refusing it would review a recursive listing in any such checkout.
///
/// The target's own name is still held to the sensitive screens, so a link
/// that stands in for a credential file keeps the review.
pub(super) fn single_outside_name(path: &Path, target: Option<&Path>, home: Option<&str>) -> bool {
    target.is_some_and(|target| {
        target.is_file()
            && !super::search_scope_walk::sensitive_scope_file(path, home)
            && !super::search_scope_walk::sensitive_scope_file(target, home)
    })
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
