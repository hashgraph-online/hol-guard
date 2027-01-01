//! Which checkouts a folder that a command removes holds.
//!
//! The whole folder is read: `node_modules`, `target` and `.venv` go deeper
//! than any small limit and are removed every day, so a search that stopped
//! early would either ask about all of them or miss a checkout. Only names are
//! read, and several threads share the work. A search that could not finish
//! says so and is never taken for a complete one.

use super::index_parent_is_directory;
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// How deep the search goes, and how many entries it reads.
const DEPTH: usize = 64;
const ENTRIES: usize = 1_000_000;
/// How many checkouts are asked. A removal that takes more keeps its review.
pub(super) const CHECKOUTS: usize = 12;
/// How long the searches of one hook call may take together.
const TIME: Duration = Duration::from_millis(if cfg!(test) { 60_000 } else { 1_500 });
/// How many threads read, and how many folders are worth another one.
const READERS: usize = 8;
const FOLDERS_EACH: usize = 16;

/// Why a search did not see the whole folder.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Incomplete {
    Metadata,
    ReadDirectory,
    DepthLimit,
    EntryLimit,
    CheckoutLimit,
    TimeLimit,
}

type Found = Result<Vec<PathBuf>, Incomplete>;

thread_local! {
    /// What the open hook call has searched. None outside a call.
    static SEARCHED: RefCell<Option<Vec<(PathBuf, Found)>>> = const { RefCell::new(None) };
    /// How long those searches took.
    static SPENT: Cell<Duration> = const { Cell::new(Duration::ZERO) };
}

/// Keep what is searched until `call_ended`: one hook call reads its command
/// several times.
pub(in crate::pretool) fn call_began() {
    SPENT.with(|spent| spent.set(Duration::ZERO));
    SEARCHED.with(|searched| *searched.borrow_mut() = Some(Vec::new()));
}

pub(in crate::pretool) fn call_ended() {
    SEARCHED.with(|searched| *searched.borrow_mut() = None);
}

pub(super) fn checked_marker(folder: &Path) -> Result<bool, Incomplete> {
    match folder.join(".git").symlink_metadata() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Incomplete::Metadata),
    }
}

/// The checkouts at and below `folder`, also one inside another, without
/// following a link: a removal takes the link alone.
pub(super) fn below(folder: &Path) -> Found {
    let known = SEARCHED.with(|searched| {
        let searched = searched.borrow();
        let known = searched.as_ref()?.iter().find(|(path, _)| path == folder);
        known.map(|(_, found)| found.clone())
    });
    if let Some(found) = known {
        return found;
    }
    let in_a_call = SEARCHED.with(|searched| searched.borrow().is_some());
    let spent = if in_a_call {
        SPENT.with(Cell::get)
    } else {
        Duration::ZERO
    };
    let began = Instant::now();
    let until = began + TIME.saturating_sub(spent);
    let found = search(folder, DEPTH, ENTRIES, CHECKOUTS, until);
    SPENT.with(|total| total.set(spent + began.elapsed()));
    SEARCHED.with(|searched| {
        if let Some(searched) = searched.borrow_mut().as_mut() {
            searched.push((folder.to_path_buf(), found.clone()));
        }
    });
    found
}

#[cfg(test)]
pub(super) fn below_with_limits(
    folder: &Path,
    depth: usize,
    entries: usize,
    checkouts: usize,
) -> Found {
    search(folder, depth, entries, checkouts, Instant::now() + TIME)
}

pub(super) fn search(
    folder: &Path,
    depth_limit: usize,
    entries: usize,
    checkouts: usize,
    until: Instant,
) -> Found {
    let metadata = folder
        .symlink_metadata()
        .map_err(|_| Incomplete::Metadata)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Ok(Vec::new());
    }
    if !index_parent_is_directory(&metadata) {
        return Err(Incomplete::Metadata);
    }
    let read = AtomicUsize::new(0);
    let bounds = Bounds {
        read: &read,
        entries,
        until,
    };
    let mut found = Vec::new();
    let mut level = vec![folder.to_path_buf()];
    // The folders at the limit are still read: with no folder in them the
    // search is complete.
    for _ in 0..=depth_limit {
        let seen = read_level(&level, bounds)?;
        found.extend(seen.checkouts);
        if found.len() > checkouts {
            return Err(Incomplete::CheckoutLimit);
        }
        if seen.folders.is_empty() {
            return Ok(found);
        }
        level = seen.folders;
    }
    Err(Incomplete::DepthLimit)
}

#[derive(Clone, Copy)]
struct Bounds<'a> {
    read: &'a AtomicUsize,
    entries: usize,
    until: Instant,
}

#[derive(Default)]
struct Seen {
    checkouts: Vec<PathBuf>,
    folders: Vec<PathBuf>,
}

fn read_level(level: &[PathBuf], bounds: Bounds<'_>) -> Result<Seen, Incomplete> {
    let readers = level.len().div_ceil(FOLDERS_EACH).min(READERS);
    if readers < 2 {
        return read_folders(level, bounds);
    }
    let mut all = Seen::default();
    std::thread::scope(|scope| {
        let readers: Vec<_> = level
            .chunks(level.len().div_ceil(readers))
            .map(|part| scope.spawn(move || read_folders(part, bounds)))
            .collect();
        for reader in readers {
            let seen = reader.join().map_err(|_| Incomplete::ReadDirectory)??;
            all.checkouts.extend(seen.checkouts);
            all.folders.extend(seen.folders);
        }
        Ok(all)
    })
}

/// A different spelling may be a distinct directory, even on Windows.
/// Only a matching no-follow filesystem identity is a marker alias.
fn case_variant_is_marker(folder: &Path, variant: &Path) -> Result<bool, Incomplete> {
    if !checked_marker(folder)? {
        return Ok(false);
    }
    marker_alias(&folder.join(".git"), variant).map_err(|_| Incomplete::Metadata)
}

#[cfg(unix)]
fn marker_alias(literal: &Path, variant: &Path) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let literal = literal.symlink_metadata()?;
    let variant = variant.symlink_metadata()?;
    if literal.ino() == 0 || variant.ino() == 0 {
        return Err(std::io::ErrorKind::Unsupported.into());
    }
    Ok(literal.dev() == variant.dev() && literal.ino() == variant.ino())
}

#[cfg(windows)]
fn open_marker_leaf(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;

    // Data/list access participates in Windows share checking; attributes
    // alone do not. No bytes are read. Open the leaf itself without delete
    // sharing, including a directory or a reparse point.
    std::fs::OpenOptions::new()
        .access_mode(0x81) // FILE_READ_ATTRIBUTES | FILE_READ_DATA / FILE_LIST_DIRECTORY
        .share_mode(0x3) // FILE_SHARE_READ | FILE_SHARE_WRITE
        .custom_flags(0x0220_0000) // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
        .open(path)
}

#[cfg(windows)]
fn marker_alias(literal: &Path, variant: &Path) -> std::io::Result<bool> {
    use guard_runtime_windows_process::exact_handle_file_id;

    // Hold both leaf handles while comparing the complete identities. This
    // does not pin parent paths or the subsequent removal.
    let literal_file = open_marker_leaf(literal)?;
    let variant_file = open_marker_leaf(variant)?;
    let literal = exact_handle_file_id(&literal_file)?;
    let variant = exact_handle_file_id(&variant_file)?;
    if !literal.has_nonzero_identity() || !variant.has_nonzero_identity() {
        return Err(std::io::ErrorKind::Unsupported.into());
    }
    Ok(literal == variant)
}

#[cfg(not(any(unix, windows)))]
fn marker_alias(_literal: &Path, _variant: &Path) -> std::io::Result<bool> {
    Err(std::io::ErrorKind::Unsupported.into())
}

fn read_folders(folders: &[PathBuf], bounds: Bounds<'_>) -> Result<Seen, Incomplete> {
    let mut seen = Seen::default();
    for folder in folders {
        if Instant::now() >= bounds.until {
            return Err(Incomplete::TimeLimit);
        }
        // It was listed a level ago and may have been swapped for a link since.
        let metadata = folder
            .symlink_metadata()
            .map_err(|_| Incomplete::Metadata)?;
        if !index_parent_is_directory(&metadata) {
            return Err(Incomplete::Metadata);
        }
        let mut checkout = false;
        for entry in std::fs::read_dir(folder).map_err(|_| Incomplete::ReadDirectory)? {
            let entry = entry.map_err(|_| Incomplete::ReadDirectory)?;
            let read = bounds.read.fetch_add(1, Ordering::Relaxed);
            if read >= bounds.entries {
                return Err(Incomplete::EntryLimit);
            }
            if read % 1_024 == 1_023 && Instant::now() >= bounds.until {
                return Err(Incomplete::TimeLimit);
            }
            let name = entry.file_name();
            if name == ".git"
                || (name.eq_ignore_ascii_case(".git")
                    && case_variant_is_marker(folder, &entry.path())?)
            {
                checkout = true;
                continue;
            }
            let kind = entry.file_type().map_err(|_| Incomplete::Metadata)?;
            if kind.is_symlink() || !kind.is_dir() {
                continue;
            }
            seen.folders.push(entry.path());
        }
        if checkout {
            seen.checkouts.push(folder.clone());
        }
    }
    Ok(seen)
}

#[cfg(test)]
mod tests {
    use super::{below_with_limits, case_variant_is_marker, marker_alias, Incomplete};

    #[test]
    fn marker_identity_distinguishes_missing_and_different_objects() {
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path();
        let variant = root.join("variant");
        std::fs::create_dir(&variant).unwrap();
        assert_eq!(case_variant_is_marker(root, &variant), Ok(false));
        let marker = root.join(".git");
        std::fs::create_dir(&marker).unwrap();
        assert!(marker_alias(&marker, &marker).unwrap());
        assert!(!marker_alias(&marker, &variant).unwrap());
        assert_eq!(
            marker_alias(&marker, &root.join("missing"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(
            case_variant_is_marker(root, &root.join("missing")),
            Err(Incomplete::Metadata)
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_swapped_for_a_link_is_not_read() {
        use super::{read_folders, Bounds, ENTRIES, TIME};

        let temp = tempfile::TempDir::new().unwrap();
        let (other, link) = (temp.path().join("other"), temp.path().join("link"));
        std::fs::create_dir(&other).unwrap();
        std::os::unix::fs::symlink(&other, &link).unwrap();
        let read = std::sync::atomic::AtomicUsize::new(0);
        let bounds = Bounds {
            read: &read,
            entries: ENTRIES,
            until: std::time::Instant::now() + TIME,
        };
        let seen = read_folders(&[link], bounds);
        assert_eq!(seen.err(), Some(Incomplete::Metadata));
    }

    #[cfg(unix)]
    #[test]
    fn marker_identity_does_not_follow_a_symlink() {
        let temp = tempfile::TempDir::new().unwrap();
        let marker = temp.path().join(".git");
        let link = temp.path().join("link");
        std::fs::create_dir(&marker).unwrap();
        std::os::unix::fs::symlink(&marker, &link).unwrap();
        assert!(!marker_alias(&marker, &link).unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn marker_leaf_handles_deny_rename_until_released() {
        let temp = tempfile::TempDir::new().unwrap();
        let marker = temp.path().join(".git");
        let renamed = temp.path().join("renamed");
        std::fs::create_dir(&marker).unwrap();
        let first = super::open_marker_leaf(&marker).unwrap();
        let second = super::open_marker_leaf(&marker).unwrap();
        let error = std::fs::rename(&marker, &renamed).unwrap_err();
        // Windows filesystems report either access-denied or sharing violation.
        assert!(matches!(error.raw_os_error(), Some(5 | 32)));
        assert!(marker.is_dir() && !renamed.exists());
        drop(first);
        let error = std::fs::rename(&marker, &renamed).unwrap_err();
        assert!(matches!(error.raw_os_error(), Some(5 | 32)));
        drop(second);
        std::fs::rename(&marker, &renamed).unwrap();
        assert!(!marker.exists() && renamed.is_dir());
    }

    #[cfg(windows)]
    #[test]
    fn marker_identity_does_not_follow_a_junction() {
        let temp = tempfile::TempDir::new().unwrap();
        let marker = temp.path().join(".git");
        let junction = temp.path().join("junction");
        std::fs::create_dir(&marker).unwrap();
        assert!(std::process::Command::new("cmd.exe")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&marker)
            .output()
            .unwrap()
            .status
            .success());
        let same = marker_alias(&marker, &junction);
        // Unlink the synthetic junction before dropping the fixture.
        std::fs::remove_dir(&junction).unwrap();
        assert!(!same.unwrap());
    }

    #[test]
    fn case_variant_marker_follows_disk_identity() {
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join(".GIT")).unwrap();
        let expected = if root.join(".git").exists() {
            vec![root.to_path_buf()]
        } else {
            Vec::new()
        };
        assert_eq!(below_with_limits(root, 2, 16, 2), Ok(expected));
    }

    #[test]
    fn distinct_case_variant_directory_is_searched_within_limits() {
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join(".git")).unwrap();
        let variant = root.join(".GIT");
        if variant.exists() {
            // On a case-insensitive directory, the variant is not another
            // directory; the real marker must still be skipped.
            assert_eq!(
                below_with_limits(root, 0, 1, 1),
                Ok(vec![root.to_path_buf()])
            );
            return;
        }
        let nested = variant.join("nested");
        std::fs::create_dir_all(nested.join(".git")).unwrap();
        assert_eq!(
            below_with_limits(root, 2, 4, 2),
            Ok(vec![root.to_path_buf(), nested])
        );
        assert_eq!(
            below_with_limits(root, 2, 4, 1),
            Err(Incomplete::CheckoutLimit)
        );
        assert_eq!(
            below_with_limits(root, 0, 4, 2),
            Err(Incomplete::DepthLimit)
        );
        assert_eq!(
            below_with_limits(root, 2, 3, 2),
            Err(Incomplete::EntryLimit)
        );
    }
}
