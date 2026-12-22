//! Which names under a box's roots mark a credential store.

use std::path::{Path, PathBuf};

use super::{CREDENTIAL_NAMES_REASON_CODE, MAX_CREDENTIAL_NAMES};
use crate::restricted_command::RestrictedPytestError;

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

/// The credential-named files the box withholds: all of `named` but the
/// tracked, secret-free documents the read review opens and the files that
/// still hold the blob their repository committed. The object store under
/// `.git` already gives a command the second kind, so withholding them hides
/// nothing and only breaks `git add -u` or a reader handed `git ls-files`.
/// Too many to name, or a name that is not text, refuses the box, so the
/// command keeps its review.
pub(super) fn untracked(
    named: Vec<(PathBuf, &Path)>,
) -> Result<Vec<PathBuf>, RestrictedPytestError> {
    use crate::pretool::search_scope_tracked::blobs::CommittedBlobs;
    use crate::pretool::search_scope_tracked::names::{document_walk, tracked_document};
    let _walk = document_walk();
    let mut committed = CommittedBlobs::default();
    let kept: Vec<PathBuf> = named
        .into_iter()
        .filter(|(path, root)| !tracked_document(path, root.to_str()))
        .filter(|(path, _)| !committed.unchanged(path))
        .map(|(path, _)| path)
        .collect();
    if kept.len() > MAX_CREDENTIAL_NAMES || kept.iter().any(|name| name.to_str().is_none()) {
        return Err(RestrictedPytestError::new(
            CREDENTIAL_NAMES_REASON_CODE,
            "HOL Guard did not run this command in its workspace sandbox: the workspace holds \
             more credential-named files than the sandbox can withhold by name.",
        ));
    }
    Ok(kept)
}
