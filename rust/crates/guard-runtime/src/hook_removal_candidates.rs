use std::fs;
use std::path::PathBuf;

use super::Candidates;

/// Existing candidates with a sweepable suffix, split into regular files
/// inside a root and symlinks, each kept once in request order. The last
/// result records a filesystem error that prevented checking the scope.
pub(super) fn split_candidates(
    candidates: Candidates,
    roots: &[PathBuf],
) -> (Candidates, Candidates, bool) {
    let mut incomplete = false;
    let roots: Vec<PathBuf> = roots
        .iter()
        .filter_map(|root| match fs::canonicalize(root) {
            Ok(resolved) => Some(resolved),
            Err(error) => {
                incomplete |= error.kind() != std::io::ErrorKind::NotFound;
                None
            }
        })
        .collect();
    let mut files: Candidates = Vec::new();
    let mut links: Candidates = Vec::new();
    for (text, path) in candidates {
        let sweepable = matches!(
            path.extension().and_then(|suffix| suffix.to_str()),
            Some("json" | "toml")
        );
        let seen = files.iter().chain(&links).any(|(_, known)| *known == path);
        if !sweepable || seen {
            continue;
        }
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() => links.push((text, path)),
            Ok(metadata) if metadata.is_file() => match fs::canonicalize(&path) {
                Ok(resolved) if roots.iter().any(|root| resolved.starts_with(root)) => {
                    files.push((text, path));
                }
                _ => incomplete = true,
            },
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => incomplete = true,
            _ => {}
        }
    }
    (files, links, incomplete)
}
