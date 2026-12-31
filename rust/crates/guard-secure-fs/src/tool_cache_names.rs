//! Names below a tool's own folder in `~/.cache`.

use std::io::ErrorKind;
use std::path::Path;

use super::{download_cache, hidden_file_clears, HARNESS_DIRECTORIES};

/// Caches a package or model manager fills with other people's files.
const FETCHED_CACHES: [&str; 20] = [
    "bun",
    "cargo",
    "composer",
    "deno",
    "electron",
    "go-build",
    "huggingface",
    "ms-playwright",
    "node",
    "node-gyp",
    "npm",
    "pip",
    "pipx",
    "pnpm",
    "pre-commit",
    "pypoetry",
    "torch",
    "uv",
    "vcpkg",
    "yarn",
];

/// Whether a content read may open `file`, whose lowercased names below the
/// home directory are `lowered`, as text a tool wrote in its own cache.
///
/// A repository checked out below the cache has its own rule, which answers
/// for committed files only, so nothing in one is read here.
pub fn own_cache_file_allowed(lowered: &[String], file: &Path) -> bool {
    let Some((name, parents)) = lowered.split_last() else {
        return false;
    };
    own_cache_text(parents, name)
        && hidden_file_clears(lowered)
        && file
            .ancestors()
            .skip(1)
            .take(parents.len())
            .all(holds_no_repository)
}

/// A lookup that fails for another reason proves nothing.
fn holds_no_repository(folder: &Path) -> bool {
    std::fs::symlink_metadata(folder.join(".git"))
        .is_err_and(|error| error.kind() == ErrorKind::NotFound)
}

/// A log, note or script a tool wrote below its own folder in `~/.cache`,
/// such as `~/.cache/release-check/run.log`.
///
/// Those are a tool's working files, the same text it could have left in the
/// temporary directory. The list of endings is closed: a token or a session a
/// tool caches is written as JSON, as a database or under a bare name, and
/// each of those keeps its review. So does a file directly in `~/.cache`, a
/// cache of fetched packages and a coding agent's own cache.
fn own_cache_text(parents: &[String], name: &str) -> bool {
    let [root, tool, rest @ ..] = parents else {
        return false;
    };
    root == ".cache"
        && !FETCHED_CACHES.contains(&tool.as_str())
        && !HARNESS_DIRECTORIES
            .iter()
            .any(|harness| harness.strip_prefix('.') == Some(tool.as_str()))
        && !download_cache(tool)
        && !rest.iter().any(|part| download_cache(part))
        && [
            ".log", ".txt", ".out", ".md", ".sh", ".py", ".js", ".ts", ".rs", ".diff", ".patch",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
}

#[cfg(test)]
#[path = "tool_cache_names_tests.rs"]
mod tests;
