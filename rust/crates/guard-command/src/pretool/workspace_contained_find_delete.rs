//! `find ROOTS -name '*.pyc' -delete` (or `-exec rm ... {} +`): removing
//! Python bytecode and caches. [`crate::find_regenerated_removal`] reads the
//! shape; this module holds the walk to the workspace.
//!
//! The removal is the one a plain `rm` of each found entry makes, so it runs
//! in the workspace sandbox once every root stays inside the workspace.

use std::path::{Component, Path};

/// Whether `arguments` (a `find` segment's words) remove only regenerated
/// names: `-delete`, or `-exec rm ... {} +` as the walk's only action.
pub(super) fn regenerated_only(arguments: &[String]) -> bool {
    crate::find_regenerated_removal(arguments).is_some()
}

/// The files a `find ... -exec sed -i ... {} +` edits or a regenerated
/// `find` removal removes, spelled as the glob that names them: each root joined
/// with the name test that bounds the walk, or the bare root when it has
/// none. `find . -name '*.py' -exec sed -i` then reads as `sed -i ./*.py`, an
/// edit the wipe screen lets through, and `find . -type f -exec sed -i` as an
/// edit of the whole root, which it does not. With no plain name test, a
/// parenthesized choice of names gives one glob per name.
pub(super) fn found_targets(segment: &crate::CommandSegmentV1) -> Option<Vec<String>> {
    if segment.executable.as_deref() != Some("find") {
        return None;
    }
    let arguments = &segment.arguments;
    let (walk, name) = match crate::find_regenerated_removal(arguments) {
        // A cache root is itself the target, not a parent of the name.
        Some(removal) => (removal.walk, (!removal.cache_roots).then_some(removal.name)),
        None => {
            crate::find_exec_sed(arguments)?;
            let at = arguments.iter().position(|word| word == "-exec")?;
            (&arguments[..at], None)
        }
    };
    let shape = crate::read_only_fanout::find_shape(walk)?;
    // A parenthesized choice bounds the walk only through every one of its
    // names: `\( -name '*.py' -o -name '*' \)` still reaches each file.
    let names: Vec<&str> = match name.or_else(|| shape.patterns.first().copied()) {
        Some(name) => vec![name],
        None => shape.name_groups.first().cloned().unwrap_or_default(),
    };
    let mut targets = Vec::new();
    for root in shape.roots {
        if names.is_empty() {
            targets.push(root.clone());
            continue;
        }
        let root = root.trim_end_matches('/');
        targets.extend(names.iter().map(|name| format!("{root}/{name}")));
    }
    Some(targets)
}

/// Whether a `find ... -delete` walk could start outside `workspace`: a root
/// that passes through a symbolic link, or resolves anywhere but inside the
/// workspace, from any directory the command can stand in when it runs
/// (starting at `cwd`). Such a walk keeps the review.
pub(super) fn leaves_workspace(
    model: &crate::CanonicalCommandV1,
    cwd: &Path,
    workspace: &Path,
) -> bool {
    let deletes: Vec<(usize, &crate::CommandSegmentV1)> = model
        .segments
        .iter()
        .enumerate()
        .filter(|(_, segment)| {
            segment.executable.as_deref() == Some("find") && regenerated_only(&segment.arguments)
        })
        .collect();
    if deletes.is_empty() {
        return false;
    }
    let (Some(locations), Ok(root)) = (super::cwd::locations(model, cwd), workspace.canonicalize())
    else {
        return true;
    };
    deletes.iter().any(|(index, segment)| {
        let Some(directories) = locations.get(*index).filter(|found| !found.is_empty()) else {
            return true;
        };
        let Some(shape) = crate::find_regenerated_removal(&segment.arguments)
            .and_then(|removal| crate::read_only_fanout::find_shape(removal.walk))
        else {
            return true;
        };
        directories.iter().any(|directory| {
            shape
                .roots
                .iter()
                .any(|operand| escapes(directory, operand, &root))
        })
    })
}

/// Whether `operand`, read from `directory`, crosses a symbolic link or lands
/// outside `root`. A component that does not exist yet ends the walk: find
/// reports it missing and deletes nothing there.
fn escapes(directory: &Path, operand: &str, root: &Path) -> bool {
    let Ok(start) = directory.canonicalize() else {
        return true;
    };
    if !start.starts_with(root) {
        return true;
    }
    let mut path = start;
    for part in Path::new(operand).components() {
        match part {
            Component::CurDir => continue,
            Component::Normal(name) => path.push(name),
            _ => return true,
        }
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    !path.starts_with(root)
}

/// At most this many repositories found inside the walk are proved one by
/// one; more keep the review.
const NESTED_REPOSITORIES: usize = 4;

/// Whether a recursive cache removal could take a file Git still keeps: a
/// tracked file, or an untracked one no ignore rule covers, at or under any
/// entry with a cache name below the walk's roots (or a root that has one).
/// Git lists kept files and repository boundaries. A bounded metadata walk
/// checks folded untracked directories, including ignored trees. A walk
/// that could enter a submodule keeps the review. A nested repository or a
/// linked worktree inside the walk is held to the same proof with its own
/// Git, run in that repository; one nested deeper still keeps the review.
/// The queries run from the workspace root, so a walk that may start
/// anywhere else keeps the review, as does a query that fails.
///
/// `list` runs a read-only Git query in the workspace (`None`) or in a
/// repository the walk reaches (`Some`), and answers `None` when it cannot.
pub(super) fn reaches_kept_files(
    removal: &crate::parser_find_removal::FindRemoval<'_>,
    directories: &[std::path::PathBuf],
    root: &Path,
    mut list: impl FnMut(Option<&Path>, &[String]) -> Option<Vec<u8>>,
) -> bool {
    if directories
        .iter()
        .any(|directory| directory.canonicalize().ok().as_deref() != Some(root))
    {
        return true;
    }
    let Some(shape) = crate::read_only_fanout::find_shape(removal.walk) else {
        return true;
    };
    let roots: Vec<&str> = shape.roots.iter().map(String::as_str).collect();
    let Some(nested) = kept_or_nested(root, &roots, |query| list(None, query)) else {
        return true;
    };
    // A repository at or under a cache-named folder goes with that folder,
    // whatever its own Git keeps, and the workspace may ignore the folder.
    let under_cache = |repository: &std::path::PathBuf| {
        repository.strip_prefix(root).ok().is_none_or(|relative| {
            relative
                .components()
                .any(|part| part.as_os_str().to_str().is_none_or(is_cache_name))
        })
    };
    if nested.len() > NESTED_REPOSITORIES || nested.iter().any(under_cache) {
        return true;
    }
    nested.iter().any(|repository| {
        kept_or_nested(repository, &["."], |query| {
            list(Some(repository.as_path()), query)
        })
        .is_none_or(|deeper| !deeper.is_empty())
    })
}

/// The repositories nested inside the walk when Git in `root` keeps nothing
/// the walk could remove, or `None` when it may keep something or cannot
/// tell.
fn kept_or_nested(
    root: &Path,
    roots: &[&str],
    mut list: impl FnMut(&[String]) -> Option<Vec<u8>>,
) -> Option<Vec<std::path::PathBuf>> {
    let words = |flags: &[&str]| -> Vec<String> {
        ["ls-files"]
            .iter()
            .chain(flags)
            .chain(&["--"])
            .map(|word| (*word).to_owned())
            .collect()
    };
    let mut kept = words(&["--cached", "--others", "--exclude-standard"]);
    // Modes only, so a large checkout stays far below the probe's output cap.
    let mut gitlinks = words(&["-z", "--cached", "--format=%(objectmode)"]);
    // No ignore rules: `find` walks ignored trees too. Git lists a directory
    // holding no tracked file as one entry.
    let mut untracked = words(&["-z", "--others", "--directory", "--no-empty-directory"]);
    let mut ancestor_links = words(&["-z", "--cached", "--format=%(objectmode) %(path)"]);
    let mut ancestor_names = Vec::new();
    for operand in roots {
        let base = operand.trim_start_matches("./").trim_end_matches('/');
        // Check the actual walk root and its ancestors, not just entries
        // returned by the outer Git index.
        let mut directory = root.to_path_buf();
        let mut parts = Path::new(base).components().peekable();
        let mut name = String::new();
        while let Some(part) = parts.next() {
            let part = match part {
                Component::CurDir => continue,
                Component::Normal(part) => part,
                _ => return None,
            };
            let part = part.to_str()?;
            directory.push(part);
            if repository_marker(&directory) {
                return None;
            }
            if !name.is_empty() {
                name.push('/');
            }
            name.push_str(part);
            if parts.peek().is_some() {
                ancestor_links.push(format!(":(literal){name}"));
                ancestor_names.push(name.clone());
            }
        }
        let prefix = match base {
            "" | "." => String::new(),
            base => format!("{base}/"),
        };
        // `find` tests the roots too, so a root named like a cache is
        // removed whole: whatever is under it, and the root itself when it
        // is a file that only carries a cache name.
        let last = base.rsplit('/').next().unwrap_or(base);
        if is_cache_name(last) {
            kept.push(format!(":(glob,icase){prefix}**"));
            kept.push(format!(":(literal){base}"));
        }
        for name in crate::parser_find_removal::CACHE_DIRECTORIES {
            kept.push(format!(":(glob,icase){prefix}**/{name}"));
            kept.push(format!(":(glob,icase){prefix}**/{name}/**"));
        }
        let literal = format!(":(literal){}", if base.is_empty() { "." } else { base });
        gitlinks.push(literal.clone());
        untracked.push(literal);
    }
    if list(&kept).is_none_or(|listed| !listed.is_empty()) {
        return None;
    }
    // The listing above stops at a submodule or a nested repository, but
    // `find` walks into both; their files are work it cannot see. A submodule
    // keeps the review; a nested repository is found below and proved alone.
    let submodule = |modes: Vec<u8>| modes.split(|byte| *byte == 0).any(|mode| mode == b"160000");
    if list(&gitlinks).is_none_or(submodule) {
        return None;
    }
    // A literal ancestor pathspec can also match siblings. Only an exact
    // ancestor gitlink is relevant here; descendants were checked above.
    if !ancestor_names.is_empty()
        && list(&ancestor_links).is_none_or(|listed| {
            listed.split(|byte| *byte == 0).any(|entry| {
                entry.strip_prefix(b"160000 ").is_some_and(|name| {
                    ancestor_names
                        .iter()
                        .any(|ancestor| ancestor.as_bytes() == name)
                })
            })
        })
    {
        return None;
    }
    other_repositories(root, &list(&untracked)?)
}

fn is_cache_name(name: &str) -> bool {
    crate::parser_find_removal::CACHE_DIRECTORIES
        .iter()
        .any(|cache| cache.eq_ignore_ascii_case(name))
}

/// A marker (including a gitfile or a link), or uncertainty reading it,
/// prevents treating independently owned files as generated workspace data.
fn repository_marker(directory: &Path) -> bool {
    !matches!(
        std::fs::symlink_metadata(directory.join(".git")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}

/// Inspect folded untracked directories without following links, and name
/// every repository inside them: a directory whose `.git` is a directory or a
/// gitfile. The walk does not enter one; its own Git answers for it. A `.git`
/// of any other kind, an unreadable entry or a spent budget answers `None`.
/// The work limit is shared across the listing. Only filesystem metadata is
/// read.
fn other_repositories(root: &Path, listed: &[u8]) -> Option<Vec<std::path::PathBuf>> {
    let started = std::time::Instant::now();
    let spent = || started.elapsed() >= std::time::Duration::from_millis(100);
    let mut remaining = 16_384usize;
    let mut found = Vec::new();
    for entry in listed.split(|byte| *byte == 0) {
        let Some(directory) = entry.strip_suffix(b"/") else {
            continue;
        };
        let relative = Path::new(std::str::from_utf8(directory).ok()?);
        if relative.as_os_str().is_empty()
            || !relative
                .components()
                .all(|part| matches!(part, Component::Normal(_)))
        {
            return None;
        }
        let mut pending = vec![root.join(relative)];
        while let Some(directory) = pending.pop() {
            if spent()
                || !std::fs::symlink_metadata(&directory)
                    .is_ok_and(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
            {
                return None;
            }
            if repository_marker(&directory) {
                let marker = std::fs::symlink_metadata(directory.join(".git")).ok()?;
                let kind = marker.file_type();
                if !(kind.is_dir() || kind.is_file()) {
                    return None;
                }
                found.push(directory);
                continue;
            }
            for entry in std::fs::read_dir(&directory).ok()? {
                if remaining == 0 || spent() {
                    return None;
                }
                remaining -= 1;
                let entry = entry.ok()?;
                let kind = entry.file_type().ok()?;
                if kind.is_dir() && !kind.is_symlink() {
                    pending.push(entry.path());
                }
            }
        }
    }
    (!spent()).then_some(found)
}
