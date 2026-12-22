//! Which names under a box's roots mark a credential store.

use std::path::Path;

/// Whether `relative`, a path below `root`, is named like a credential store
/// by the rule the read review applies. A name inside `.git` is Git's own
/// bookkeeping, such as a branch named for a feature, not a stored secret.
/// A name inside a Cargo build directory is a compiled file named for the
/// source it was built from, such as the test binary of `tests/secret_scan.rs`;
/// source names are exempt, so their build outputs are too.
pub(super) fn credential_named(root: &Path, relative: &str) -> bool {
    !relative
        .split('/')
        .any(|part| part.eq_ignore_ascii_case(".git"))
        && guard_secure_fs::credential_named_path(Path::new(relative))
        && !in_cargo_build_directory(root, relative)
}

/// Whether `relative` lies under a `target` directory beside a `Cargo.toml`.
fn in_cargo_build_directory(root: &Path, relative: &str) -> bool {
    let parts: Vec<&str> = relative.split('/').collect();
    parts
        .iter()
        .enumerate()
        .take(parts.len().saturating_sub(1))
        .any(|(at, part)| {
            *part == "target"
                && std::fs::symlink_metadata(root.join(parts[..at].join("/")).join("Cargo.toml"))
                    .is_ok_and(|metadata| metadata.is_file())
        })
}
