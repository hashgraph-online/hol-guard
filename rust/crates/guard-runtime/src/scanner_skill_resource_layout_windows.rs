//! Keep checked directory ancestry bound while enumerating resource types.

use super::{Issue, MAX_DEPTH, MAX_ENTRIES};
use crate::skill_identity_platform::{opened_stat_key, stat_key, unsupported_reparse, StatKey};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

fn link(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink() || unsupported_reparse(meta)
}

fn sort_key(name: &OsStr) -> Vec<u32> {
    char::decode_utf16(name.encode_wide())
        .map(|unit| match unit {
            Ok(c) => u32::from(c),
            Err(e) => u32::from(e.unpaired_surrogate()),
        })
        .collect()
}

fn canonical_key(path: &Path) -> Vec<u32> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    let unc: Vec<u16> = r"\\?\UNC\".encode_utf16().collect();
    let verbatim: Vec<u16> = r"\\?\".encode_utf16().collect();
    let normalized = if wide.starts_with(&unc) {
        [vec![b'\\' as u16, b'\\' as u16], wide[unc.len()..].to_vec()].concat()
    } else if wide.starts_with(&verbatim) {
        wide[verbatim.len()..].to_vec()
    } else {
        wide
    };
    let mut key = Vec::new();
    for unit in char::decode_utf16(normalized) {
        match unit {
            Ok(c) => key.extend(c.to_lowercase().map(u32::from)),
            Err(e) => key.push(u32::from(e.unpaired_surrogate())),
        }
    }
    key
}

fn verify_path(path: &Path, expected: StatKey) -> Result<(), Issue> {
    let canonical = path.canonicalize().map_err(|_| Issue::Unavailable)?;
    if canonical_key(&canonical) != canonical_key(path) {
        return Err(Issue::DirectoryLink);
    }
    let meta = fs::symlink_metadata(path).map_err(|_| Issue::Unavailable)?;
    if link(&meta)
        || !meta.is_dir()
        || stat_key(path, &meta).map_err(|_| Issue::Unavailable)? != expected
    {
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
    if link(&meta) || !meta.is_dir() {
        return Some(Issue::NotDirectory);
    }
    if !was_absolute {
        return Some(Issue::DirectoryLink);
    }
    let result = (|| {
        let expected = stat_key(path, &meta).map_err(|_| Issue::Unavailable)?;
        let mut remaining = MAX_ENTRIES;
        walk(path, expected, 0, &mut remaining)
    })();
    result.err()
}

fn walk(path: &Path, expected: StatKey, depth: usize, remaining: &mut usize) -> Result<(), Issue> {
    verify_path(path, expected)?;
    // Traversal-only handles retain the rename barrier without requesting
    // directory listing rights on ancestors. Children are never read for content.
    let binding = guard_runtime_windows_process::bind_traversal_directory(path)
        .map_err(|_| Issue::Unavailable)?;
    if opened_stat_key(path, binding.handle()).map_err(|_| Issue::Unavailable)? != expected {
        return Err(Issue::Unavailable);
    }
    let mut names: Vec<OsString> = Vec::new();
    for entry in fs::read_dir(binding.path()).map_err(|_| Issue::Unavailable)? {
        let name = entry.map_err(|_| Issue::Unavailable)?.file_name();
        if names.len() == *remaining {
            return Err(Issue::EntryLimit);
        }
        names.push(name);
    }
    *remaining -= names.len();
    names.sort_by_cached_key(|name| std::cmp::Reverse(sort_key(name)));
    let mut children = Vec::new();
    for name in names {
        let child = path.join(name);
        let meta = fs::symlink_metadata(&child).map_err(|_| Issue::Unavailable)?;
        if link(&meta) || !(meta.is_file() || meta.is_dir()) {
            return Err(Issue::LinkOrSpecial);
        }
        if meta.is_dir() {
            if depth == MAX_DEPTH {
                return Err(Issue::NestingLimit);
            }
            let seen = stat_key(&child, &meta).map_err(|_| Issue::Unavailable)?;
            children.push((child, seen));
        }
    }
    verify_path(path, expected).map_err(|_| Issue::Unavailable)?;
    for (child, seen) in children.into_iter().rev() {
        walk(&child, seen, depth + 1, remaining)?;
    }
    drop(binding);
    Ok(())
}
