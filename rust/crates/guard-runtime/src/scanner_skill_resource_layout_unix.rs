//! Descriptor-relative enumeration prevents a replaced directory from redirecting a scan.

use super::{Issue, MAX_DEPTH, MAX_ENTRIES};
use nix::dir::Dir;
use nix::fcntl::{AtFlags, OFlag};
use nix::sys::stat::{fstat, fstatat, FileStat, Mode};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

#[derive(Clone, Copy, Eq, PartialEq)]
struct Identity {
    dev: u64,
    ino: u64,
    mtime: i128,
}

#[allow(clippy::unnecessary_cast)]
fn identity(stat: &FileStat) -> Identity {
    Identity {
        dev: stat.st_dev as u64,
        ino: stat.st_ino as u64,
        mtime: i128::from(stat.st_mtime) * 1_000_000_000 + i128::from(stat.st_mtime_nsec),
    }
}

fn metadata_identity(meta: &fs::Metadata) -> Identity {
    Identity {
        dev: meta.dev(),
        ino: meta.ino(),
        mtime: i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
    }
}

fn directory_flags() -> OFlag {
    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC
}

// Python ranks decoded Unicode code points, with surrogateescape for non-UTF8
// Unix filenames. Keep ordering even when two findings compete for the first
// reported issue; no filenames are ever emitted in the result.
fn sort_key(name: &OsStr) -> Vec<u32> {
    let mut bytes = name.as_bytes();
    let mut key = Vec::new();
    while !bytes.is_empty() {
        match std::str::from_utf8(bytes) {
            Ok(valid) => {
                key.extend(valid.chars().map(u32::from));
                break;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                let prefix = std::str::from_utf8(&bytes[..valid]).expect("valid UTF-8 prefix");
                key.extend(prefix.chars().map(u32::from));
                let invalid = error.error_len().unwrap_or(bytes.len() - valid);
                key.extend(
                    bytes[valid..valid + invalid]
                        .iter()
                        .map(|b| 0xdc00 + u32::from(*b)),
                );
                bytes = &bytes[valid + invalid..];
            }
        }
    }
    key
}

fn verify_path(path: &Path, expected: Identity) -> Result<(), Issue> {
    // Python Path.resolve retains the requested spelling for an ordinary
    // macOS directory, even on a case-insensitive or normalizing filesystem.
    // Reject lexical aliases and actual links, not alternate spellings of
    // the same directory. Keep the descriptor identity checks below.
    use std::path::{Component, PathBuf};
    let normalized: PathBuf = path.components().collect();
    if !path.is_absolute()
        || normalized.as_os_str() != path.as_os_str()
        || path.components().any(|part| part == Component::ParentDir)
    {
        return Err(Issue::DirectoryLink);
    }
    let canonical = path.canonicalize().map_err(|_| Issue::Unavailable)?;
    // The original exact-spelling case needs no repeated ancestor stats.
    // A different spelling is only accepted after checking every prefix;
    // an inaccessible prefix is unavailable, never proof of no link.
    if canonical.as_os_str() != path.as_os_str() {
        for ancestor in path.ancestors().skip(1) {
            let stat = fs::symlink_metadata(ancestor).map_err(|_| Issue::Unavailable)?;
            if stat.file_type().is_symlink() {
                return Err(Issue::DirectoryLink);
            }
            if !stat.is_dir() {
                return Err(Issue::Unavailable);
            }
        }
    }
    let stat = fs::symlink_metadata(path).map_err(|_| Issue::Unavailable)?;
    if stat.file_type().is_symlink() {
        return Err(Issue::DirectoryLink);
    }
    if !stat.is_dir() || metadata_identity(&stat) != expected {
        return Err(Issue::Unavailable);
    }
    Ok(())
}

pub(super) fn inspect(path: &Path, was_absolute: bool) -> Option<Issue> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return Some(Issue::Unavailable),
    };
    if !meta.is_dir() {
        return Some(Issue::NotDirectory);
    }
    if !was_absolute {
        return Some(Issue::DirectoryLink);
    }
    let expected = metadata_identity(&meta);
    let result = (|| {
        verify_path(path, expected)?;
        let dir =
            Dir::open(path, directory_flags(), Mode::empty()).map_err(|_| Issue::Unavailable)?;
        let mut remaining = MAX_ENTRIES;
        walk(dir, path, expected, 0, &mut remaining)
    })();
    result.err()
}

fn walk(
    mut dir: Dir,
    path: &Path,
    expected: Identity,
    depth: usize,
    remaining: &mut usize,
) -> Result<(), Issue> {
    verify_path(path, expected)?;
    if identity(&fstat(&dir).map_err(|_| Issue::Unavailable)?) != expected {
        return Err(Issue::Unavailable);
    }
    let mut names: Vec<OsString> = Vec::new();
    for entry in dir.iter() {
        let entry = entry.map_err(|_| Issue::Unavailable)?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        if names.len() == *remaining {
            return Err(Issue::EntryLimit);
        }
        names.push(OsStr::from_bytes(name).to_owned());
    }
    *remaining -= names.len();
    names.sort_by_cached_key(|name| std::cmp::Reverse(sort_key(name)));
    let mut children = Vec::new();
    for name in names {
        let stat = fstatat(&dir, name.as_os_str(), AtFlags::AT_SYMLINK_NOFOLLOW)
            .map_err(|_| Issue::Unavailable)?;
        match stat.st_mode & libc::S_IFMT {
            libc::S_IFREG => {}
            libc::S_IFDIR => {
                if depth == MAX_DEPTH {
                    return Err(Issue::NestingLimit);
                }
                children.push((name, identity(&stat)));
            }
            _ => return Err(Issue::LinkOrSpecial),
        }
    }
    verify_path(path, expected).map_err(|_| Issue::Unavailable)?;
    for (name, seen) in children.into_iter().rev() {
        let child_path = path.join(&name);
        verify_path(&child_path, seen)?;
        let child = Dir::openat(&dir, name.as_os_str(), directory_flags(), Mode::empty())
            .map_err(|_| Issue::Unavailable)?;
        walk(child, &child_path, seen, depth + 1, remaining)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[cfg(target_os = "macos")]
    #[test]
    fn case_insensitive_resource_lookup_is_not_a_link() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap();
        let actual = path.join("Scripts");
        fs::create_dir(&actual).unwrap();
        fs::write(actual.join("fixture.txt"), b"synthetic").unwrap();
        let alternate = path.join("scripts");
        match fs::symlink_metadata(&alternate) {
            Ok(meta) => {
                assert!(
                    metadata_identity(&meta) == metadata_identity(&fs::metadata(&actual).unwrap())
                );
                assert_eq!(inspect(&alternate, true), None);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // A case-sensitive volume cannot exercise this alias.
                assert_eq!(inspect(&actual, true), None);
            }
            Err(error) => panic!("unexpected fixture lookup failure: {error}"),
        }
    }

    #[test]
    fn ancestor_symlinks_and_parent_components_are_still_refused() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap();
        let actual = path.join("actual");
        fs::create_dir_all(actual.join("scripts")).unwrap();
        let alias = path.join("alias");
        symlink(&actual, &alias).unwrap();
        assert_eq!(
            inspect(&alias.join("scripts"), true),
            Some(Issue::DirectoryLink)
        );
        assert_eq!(
            inspect(&actual.join("..").join("actual").join("scripts"), true),
            Some(Issue::DirectoryLink)
        );
    }

    #[test]
    fn readable_resource_does_not_require_listing_its_ancestor() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap();
        let ancestor = path.join("ancestor");
        let folder = ancestor.join("scripts");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("fixture.txt"), b"synthetic").unwrap();
        let original = fs::metadata(&ancestor).unwrap().permissions();
        fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o111)).unwrap();
        let result = inspect(&folder, true);
        fs::set_permissions(&ancestor, original).unwrap();
        assert_eq!(result, None);
    }

    #[test]
    fn replaced_directory_cannot_be_enumerated_through_a_new_path() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap();
        let folder = path.join("assets");
        fs::create_dir(&folder).unwrap();
        let expected = metadata_identity(&fs::symlink_metadata(&folder).unwrap());
        let dir = Dir::open(&folder, directory_flags(), Mode::empty()).unwrap();
        fs::rename(&folder, path.join("saved")).unwrap();
        symlink(path.join("saved"), &folder).unwrap();
        let mut remaining = MAX_ENTRIES;
        assert!(walk(dir, &folder, expected, 0, &mut remaining).is_err());
        assert_eq!(remaining, MAX_ENTRIES);
    }
}
