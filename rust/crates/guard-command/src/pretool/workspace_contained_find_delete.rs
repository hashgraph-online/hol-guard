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
/// edit of the whole root, which it does not.
pub(super) fn found_targets(segment: &crate::CommandSegmentV1) -> Option<Vec<String>> {
    if segment.executable.as_deref() != Some("find") {
        return None;
    }
    let arguments = &segment.arguments;
    let (walk, name) = match crate::find_regenerated_removal(arguments) {
        Some(removal) => (removal.walk, Some(removal.name)),
        None => {
            crate::find_exec_sed(arguments)?;
            let at = arguments.iter().position(|word| word == "-exec")?;
            (&arguments[..at], None)
        }
    };
    let shape = crate::read_only_fanout::find_shape(walk)?;
    let name = name.or_else(|| shape.patterns.first().copied());
    Some(
        shape
            .roots
            .iter()
            .map(|root| match name {
                Some(name) => format!("{}/{name}", root.trim_end_matches('/')),
                None => root.clone(),
            })
            .collect(),
    )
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

/// Whether a recursive cache removal could take a file Git still keeps: a
/// tracked file, or an untracked one no ignore rule covers, at or under any
/// entry with a cache name below the walk's roots (or a root that has one).
/// One `git ls-files` lists them all; Git skips ignored trees, so a large
/// ignored `.venv` costs nothing. A walk that could enter a submodule or a
/// nested repository keeps the review too. The queries run from the
/// workspace root, so a walk that may start anywhere else keeps the review,
/// as does a query that fails.
pub(super) fn reaches_kept_files(
    removal: &crate::parser_find_removal::FindRemoval<'_>,
    directories: &[std::path::PathBuf],
    root: &Path,
    mut list: impl FnMut(&[String]) -> Option<Vec<u8>>,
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
    let words = |flags: &[&str]| -> Vec<String> {
        ["ls-files"]
            .iter()
            .chain(flags)
            .chain(&["--"])
            .map(|word| (*word).to_owned())
            .collect()
    };
    let mut kept = words(&["--cached", "--others", "--exclude-standard"]);
    let mut walked = words(&["-z", "--stage", "--others", "--exclude-standard"]);
    for operand in shape.roots {
        let base = operand.trim_start_matches("./").trim_end_matches('/');
        let prefix = match base {
            "" | "." => String::new(),
            base => format!("{base}/"),
        };
        // `find` tests the roots too, so a root named like a cache is
        // removed whole.
        let last = base.rsplit('/').next().unwrap_or(base);
        if is_cache_name(last) {
            kept.push(format!(":(glob,icase){prefix}**"));
        }
        for name in crate::parser_find_removal::CACHE_DIRECTORIES {
            kept.push(format!(":(glob,icase){prefix}**/{name}"));
            kept.push(format!(":(glob,icase){prefix}**/{name}/**"));
        }
        walked.push(format!(
            ":(literal){}",
            if base.is_empty() { "." } else { base }
        ));
    }
    if list(&kept).is_none_or(|listed| !listed.is_empty()) {
        return true;
    }
    // The listing above stops at a submodule or a nested repository, but
    // `find` walks into both; their files are work it cannot see.
    list(&walked).is_none_or(|listed| enters_another_repository(&listed))
}

fn is_cache_name(name: &str) -> bool {
    crate::parser_find_removal::CACHE_DIRECTORIES
        .iter()
        .any(|cache| cache.eq_ignore_ascii_case(name))
}

/// Whether a `git ls-files -z --stage --others` listing names a submodule
/// (a staged gitlink, mode `160000`) or an untracked nested repository,
/// which Git lists as one entry ending in `/` instead of its files.
fn enters_another_repository(listed: &[u8]) -> bool {
    listed
        .split(|byte| *byte == 0)
        .any(|entry| entry.starts_with(b"160000 ") || entry.ends_with(b"/"))
}
