//! What a macOS box test needs for Git to start inside its box.
//!
//! `/usr/bin/git` is a shim that cannot run in a box without the developer
//! directory. A test that expects the box to refuse Git would then pass
//! because Git never started, so each such test grants the directory here and
//! first runs a Git command the box allows.

use super::*;

/// The developer directory the product grants a box to execute from.
pub(super) fn developer_roots() -> Vec<PathBuf> {
    super::super::toolchains::developer_dir()
        .into_iter()
        .collect()
}

/// The read roots of a box that runs Git.
pub(super) fn read_roots() -> Vec<PathBuf> {
    let mut roots = existing(MAC_ROOTS);
    roots.extend(developer_roots());
    roots
}

/// The `PATH` of a launch: the developer tools just ahead of the shims.
pub(super) fn search_path() -> String {
    let mut entries: Vec<String> = ["/usr/bin", "/bin"].map(str::to_owned).to_vec();
    super::super::developer_shim::developer_tools_ahead_of_shims(&mut entries);
    entries.join(":")
}
