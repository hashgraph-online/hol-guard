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
/// directory, from the run's directory up, that holds a `package.json` or a
/// `node_modules` folder. When that directory is inside the root and holds a
/// `node_modules` folder but no `package.json`, npm stops there with
/// `ENOENT` and runs nothing, whatever the script is called. Only that case is
/// read. A prefix with a manifest, an `.npmrc` that could move the prefix, or
/// no prefix inside the root (npm would keep looking above it) is not.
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
    let prefix = current
        .ancestors()
        .take_while(|directory| directory.starts_with(root))
        .find(|directory| {
            directory.join("package.json").symlink_metadata().is_ok()
                || directory.join("node_modules").symlink_metadata().is_ok()
        })?;
    if prefix.join("package.json").symlink_metadata().is_ok()
        || prefix.join(".npmrc").symlink_metadata().is_ok()
        || !std::fs::metadata(prefix.join("node_modules")).is_ok_and(|entry| entry.is_dir())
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
