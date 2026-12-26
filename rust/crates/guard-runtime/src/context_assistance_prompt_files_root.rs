use super::plain;
use guard_secure_fs::credential_directory_path;
use std::fs;
use std::path::{Path, PathBuf};

/// The folder a hook's working directory belongs to: the nearest enclosing
/// repository, or the folder itself. Never the home folder, a drive root,
/// or anything inside Guard's own home.
pub(crate) fn project_root(cwd: &Path, home: &Path, guard_home: &Path) -> Option<PathBuf> {
    let cwd = plain(fs::canonicalize(cwd).ok()?);
    let home = fs::canonicalize(home)
        .map(plain)
        .unwrap_or_else(|_| home.into());
    let guard_home = fs::canonicalize(guard_home)
        .map(plain)
        .unwrap_or_else(|_| guard_home.into());
    let mut root = cwd.clone();
    for dir in cwd.ancestors().take(16) {
        if dir == home || dir.parent().is_none() {
            break;
        }
        if fs::symlink_metadata(dir.join(".git")).is_ok() {
            root = dir.to_path_buf();
            break;
        }
    }
    let refused = root == home
        || home.starts_with(&root)
        || root.starts_with(&guard_home)
        || root.components().count() < 3
        || credential_directory_path(&root);
    (!refused).then_some(root)
}
