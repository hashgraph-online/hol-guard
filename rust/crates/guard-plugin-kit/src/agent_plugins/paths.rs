//! Package paths and reads that stay inside the plugin root (§4.1).

use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::walk::MAX_TEXT_BYTES;

/// Whether a path below the plugin root stays inside it, both by its
/// components and after resolving every existing prefix and symlink.
pub(super) fn package_path_inside(root: &Path, relative: &str) -> bool {
    if !lexically_inside(relative) {
        return false;
    }
    let mut current = root.to_path_buf();
    for component in Path::new(relative).components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if current == root || !current.pop() {
                    return false;
                }
            }
            Component::Normal(name) => {
                let next = current.join(name);
                match fs::symlink_metadata(&next) {
                    Ok(_) => {
                        let Ok(resolved) = next.canonicalize() else {
                            return false;
                        };
                        if !resolved.starts_with(root) {
                            return false;
                        }
                        current = resolved;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        current = next;
                    }
                    Err(_) => return false,
                }
            }
            Component::Prefix(_) | Component::RootDir => return false,
        }
    }
    true
}

pub(super) fn lexically_inside(relative: &str) -> bool {
    if relative.starts_with(['/', '\\']) || relative.contains(':') {
        return false;
    }
    let mut depth = 0usize;
    for part in relative.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => match depth.checked_sub(1) {
                Some(next) => depth = next,
                None => return false,
            },
            _ => depth += 1,
        }
    }
    true
}

pub(super) enum Read {
    Missing,
    Outside,
    NotFile,
    Unreadable,
    Text(String),
}

/// Reads a package file, following symlinks only while they stay inside the
/// plugin root, as the specification allows.
pub(super) fn read_inside(root: &Path, relative: &Path) -> Read {
    let path = root.join(relative);
    if fs::symlink_metadata(&path).is_err() {
        return Read::Missing;
    }
    let Some(resolved) = resolve_inside(root, &path) else {
        return Read::Outside;
    };
    let Ok(metadata) = fs::metadata(&resolved) else {
        return Read::Unreadable;
    };
    if !metadata.is_file() {
        return Read::NotFile;
    }
    if metadata.len() > MAX_TEXT_BYTES {
        return Read::Unreadable;
    }
    match fs::read(&resolved).map(String::from_utf8) {
        Ok(Ok(text)) => Read::Text(text),
        _ => Read::Unreadable,
    }
}

pub(super) fn resolve_inside(root: &Path, path: &Path) -> Option<PathBuf> {
    let resolved = path.canonicalize().ok()?;
    resolved.starts_with(root).then_some(resolved)
}

#[cfg(test)]
mod tests {
    use super::lexically_inside;

    #[test]
    fn relative_paths_stay_inside() {
        assert!(lexically_inside("bin/server"));
        assert!(lexically_inside("a/../b"));
        assert!(!lexically_inside("../bin/server"));
        assert!(!lexically_inside("a/../../b"));
        assert!(!lexically_inside("/etc"));
    }
}
