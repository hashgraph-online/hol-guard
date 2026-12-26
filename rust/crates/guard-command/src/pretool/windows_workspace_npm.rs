//! `npm run <script>` from a directory where npm finds no manifest.
//!
//! npm reads a script from the manifest of its local prefix and fails with
//! `ENOENT` when that prefix holds no `package.json`. The Windows sink has no
//! npm in its sandbox, so the planner reports that failure itself instead of
//! sending the whole chain to review.
use super::run_step::bare;
use super::{plain, Action};
use crate::pretool::sink_peel::{operator, python_resolved, Token};
use std::path::Path;

/// The status npm ends with when it cannot read the manifest a script
/// would come from (`ENOENT`).
const NPM_NO_MANIFEST_STATUS: i32 = 254;

/// `npm run <script>` from a directory where npm finds no manifest, planned as
/// the failure npm reports, or `None` for every other shape.
///
/// npm reads a script from the manifest of its local prefix: the nearest
/// directory, from the run's directory up to the filesystem root, that holds a
/// `package.json` or a `node_modules` folder. When no directory does, npm uses
/// the run's directory itself. When the prefix is inside the root and holds no
/// `package.json`, npm stops there with `ENOENT` and runs nothing, whatever the
/// script is called. Only that case is read. A prefix with a manifest, an
/// `.npmrc` that could move the prefix, a prefix above the root, or a directory
/// on the way up that cannot be checked is not.
pub(super) fn npm_without_manifest(
    tokens: &[Token],
    current: &Path,
    root: &Path,
) -> Option<Action> {
    if tokens
        .iter()
        .any(|token| operator(token).is_some() || token.1)
    {
        return None;
    }
    let words: Vec<&str> = tokens.iter().map(|token| token.0.as_str()).collect();
    let [first, "run", script] = words.as_slice() else {
        return None;
    };
    if !bare(first, "npm") || !plain(script) || script.starts_with('-') {
        return None;
    }
    let mut marked = None;
    for directory in current.ancestors() {
        if present(&directory.join("package.json"))? || present(&directory.join("node_modules"))? {
            marked = Some(directory);
            break;
        }
    }
    let prefix = marked.unwrap_or(current);
    if !prefix.starts_with(root)
        || present(&prefix.join("package.json"))?
        || present(&prefix.join(".npmrc"))?
        || (marked.is_some()
            && !std::fs::metadata(prefix.join("node_modules")).is_ok_and(|entry| entry.is_dir()))
    {
        return None;
    }
    Some(Action::Fail {
        text: format!(
            "HOL Guard: npm found no package.json in {}, so npm run {script} had no script to run (npm error code ENOENT).\n",
            python_resolved(prefix, prefix.to_path_buf()).display(),
        ),
        status: NPM_NO_MANIFEST_STATUS,
    })
}

/// Whether `path` exists, or `None` when that cannot be told (an error other
/// than the path being absent, such as a folder that refuses listing).
fn present(path: &Path) -> Option<bool> {
    match path.symlink_metadata() {
        Ok(_) => Some(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}
