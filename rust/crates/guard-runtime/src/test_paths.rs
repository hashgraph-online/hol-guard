//! Paths a test can hand to the product on every platform.

use std::path::{Path, PathBuf};

/// The real path as a caller spells it. `fs::canonicalize` answers with a
/// `\\?\` prefix on Windows, which no harness sends and Guard never prints.
pub(crate) fn real(path: impl AsRef<Path>) -> PathBuf {
    let resolved = std::fs::canonicalize(path).expect("an existing path");
    crate::grok_executable_paths::strip_verbatim(resolved)
}

/// An absolute path that need not exist: `/opt/x` as written on Unix and
/// `C:\opt\x` on Windows, where `/opt/x` names no drive and is not absolute.
pub(crate) fn absolute(path: &str) -> String {
    assert!(path.starts_with('/'), "a rooted path: {path}");
    if cfg!(windows) {
        format!("C:{}", path.replace('/', "\\"))
    } else {
        path.to_owned()
    }
}

/// A relative path in the separators this platform writes.
pub(crate) fn native(path: &str) -> String {
    path.replace('/', std::path::MAIN_SEPARATOR_STR)
}

/// A Guard home only this user can read, as the store requires.
pub(crate) fn private_home() -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    #[cfg(windows)]
    crate::resident_state::protect_windows_private_path(home.path(), true, home.path()).unwrap();
    home
}
