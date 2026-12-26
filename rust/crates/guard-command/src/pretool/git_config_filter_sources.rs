//! A quick answer for the filter proof: no attributes file a tracked path
//! reads names a filter.
//!
//! `git lfs install` writes `filter.lfs.*` into the user's global
//! configuration, so almost every developer machine defines a filter. The
//! full proof then asks `check-attr` about every path in the checkout, which
//! in a checkout of a few tens of thousands of files takes longer than a
//! hook's whole budget, so a plain `git status` went to review.
//!
//! A filter runs on a path only when an attributes rule matching it sets
//! `filter`, directly or through a macro, and a macro can only be defined
//! with the word `filter` in its definition. So when no attributes source a
//! tracked path reads contains that word anywhere, no path has a filter.
//! The sources are the `.gitattributes` file of every directory holding a
//! tracked path, the repository's `info/attributes`, and the global and
//! system attributes files Git itself reports. Status and the working-tree
//! diffs clean only tracked files, so untracked ones need no answer here.
//!
//! Anything this cannot read plainly falls back to the full proof: a gitlink,
//! a tracked attributes file missing from disk, a linked or oversized one, an
//! `attr.tree` setting, or a Git too old to report its attributes files.

use super::GitQuery;
use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

/// More directories than this go to the full proof.
const MAX_DIRECTORIES: usize = 50_000;
/// A larger attributes file goes to the full proof.
const MAX_ATTRIBUTES_BYTES: u64 = 1024 * 1024;
const NAME: &str = ".gitattributes";

/// `true` when no attributes source the tracked paths of the work tree read
/// names a filter. `false` means only that this quick check did not show it.
pub(super) fn none_named(query: &GitQuery<'_>, deadline: Instant) -> bool {
    named_nowhere(query, deadline).unwrap_or(false)
}

fn named_nowhere(query: &GitQuery<'_>, deadline: Instant) -> Option<bool> {
    // These answers do not depend on one another. Each is a separate Git
    // process, and on a busy machine starting one takes long enough that
    // asking them one after another spent most of a hook's budget before the
    // first attributes file was read, so they run side by side. The index
    // listing waits until the checks that can settle without it have
    // passed: when one of them sends the command to the full proof, that
    // proof lists the index itself under the same deadline. It is listed
    // from the root, so a command run from a subfolder still sees every
    // tracked path. (A pathspec naming the top instead would turn literal
    // under a caller's `--literal-pathspecs` and list nothing.)
    let [locations, attributes_file, attr_tree, global, system] = std::thread::scope(|scope| {
        let questions: [&[&str]; 5] = [
            &[
                "rev-parse",
                "--path-format=absolute",
                "--git-dir",
                "--git-common-dir",
                "--show-toplevel",
                "--show-prefix",
            ],
            &["config", "--default=", "--get", "core.attributesfile"],
            &["config", "--default=", "--get", "attr.tree"],
            &["var", "GIT_ATTR_GLOBAL"],
            &["var", "GIT_ATTR_SYSTEM"],
        ];
        let answers = questions.map(|arguments| scope.spawn(move || query(arguments, None, None)));
        answers.map(|answer| answer.join().ok().flatten())
    });
    let [locations, attributes_file, attr_tree, global, system] =
        [locations, attributes_file, attr_tree, global, system].map(|answer| answer.and_then(text));
    let locations = locations?;
    let mut lines = locations.lines();
    let (git_dir, common_dir, root) = (lines.next()?, lines.next()?, lines.next()?);
    // The prefix line must be present even though the listing below is
    // taken from the root.
    lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    let root = std::fs::canonicalize(root).ok()?;
    // A user-set attributes path can contain symlinks and ".." segments.
    // Git's variable output may normalize them differently from its reader;
    // keep the full per-path proof rather than guess at the effective file.
    if attributes_file? != "\n" {
        return None;
    }
    // `attr.tree` reads attributes out of a tree instead of these files.
    if attr_tree? != "\n" {
        return Some(false);
    }
    let mut outside = vec![
        Path::new(git_dir).join("info/attributes"),
        Path::new(common_dir).join("info/attributes"),
    ];
    for path in [global?, system?] {
        let path = path.strip_suffix('\n')?;
        if !path.is_empty() {
            let external = PathBuf::from(path);
            // The git-var result is not a safe filesystem locator when it is
            // relative or has path-traversal components.
            if !external.is_absolute()
                || external
                    .components()
                    .any(|component| matches!(component, Component::ParentDir))
            {
                return None;
            }
            outside.push(external);
        }
    }
    for path in outside {
        if !quiet(&path, true)? {
            return Some(false);
        }
    }
    let index = query(&["ls-files", "--stage", "-z"], None, Some(&root))?;
    let mut directories = BTreeSet::new();
    let mut tracked_attributes = BTreeSet::new();
    for entry in index
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let entry = std::str::from_utf8(entry).ok()?;
        let (stage, path) = entry.split_once('\t')?;
        // A gitlink sends status into another repository and its attributes.
        if stage.starts_with("160000 ") {
            return Some(false);
        }
        if path == NAME || path.ends_with("/.gitattributes") {
            tracked_attributes.insert(path);
        }
        let mut directory = path;
        while let Some((parent, _)) = directory.rsplit_once('/') {
            if !directories.insert(parent) {
                break;
            }
            directory = parent;
        }
        if directories.len() > MAX_DIRECTORIES {
            return None;
        }
    }
    directories.insert("");
    for directory in directories {
        if Instant::now() >= deadline {
            return None;
        }
        let relative = if directory.is_empty() {
            NAME.to_owned()
        } else {
            format!("{directory}/{NAME}")
        };
        let path = root.join(&relative);
        // A tracked attributes file missing from disk is read from the
        // index, which this check does not open.
        if tracked_attributes.contains(relative.as_str())
            && std::fs::symlink_metadata(&path).is_err()
        {
            return None;
        }
        if !quiet(&path, false)? {
            return Some(false);
        }
    }
    Some(true)
}

/// Whether the attributes file at `path` is absent or never says `filter`.
/// `None` when it cannot be read plainly. Git follows a link only for the
/// files outside the work tree.
fn quiet(path: &Path, follow: bool) -> Option<bool> {
    let metadata = if follow {
        std::fs::metadata(path)
    } else {
        std::fs::symlink_metadata(path)
    };
    let metadata = match metadata {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(true),
        Err(_) => return None,
        Ok(metadata) => metadata,
    };
    if !metadata.is_file() || metadata.len() > MAX_ATTRIBUTES_BYTES {
        return None;
    }
    // Bound the actual read too: a file can be replaced or enlarged after
    // metadata, and a hook must not read an unbounded replacement.
    let file = crate::pretool::regular_file::open_regular(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_ATTRIBUTES_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_ATTRIBUTES_BYTES {
        return None;
    }
    Some(
        !bytes
            .windows(6)
            .any(|window| window.eq_ignore_ascii_case(b"filter")),
    )
}

fn text(bytes: Vec<u8>) -> Option<String> {
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
#[path = "git_config_filter_sources_tests.rs"]
mod tests;
