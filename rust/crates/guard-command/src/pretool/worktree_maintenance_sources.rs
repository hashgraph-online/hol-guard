//! Configuration sources a Git read must still find after an earlier step of
//! a worktree cleanup chain has removed paths. A cleanup must not take a
//! configuration source, an attributes file, or the route to either away
//! from a later Git step.

use super::super::git_session_probe::Probe;
use std::path::{Path, PathBuf};

/// Every file the configuration listing reports, every file an include names,
/// the repository's own paths and the implicit attributes sources must sit
/// outside the paths earlier steps removed. A source that does not exist yet
/// cannot be taken away; one that does exist must be reachable without a
/// symlink that passes through a removed entry.
pub(super) fn sources_survive(probe: &Probe, removed: &[PathBuf]) -> bool {
    if removed.is_empty() {
        return true;
    }
    let Some(paths) = probe.output(&[
        "--no-pager",
        "rev-parse",
        "--path-format=absolute",
        "--show-toplevel",
        "--absolute-git-dir",
        "--git-common-dir",
    ]) else {
        return false;
    };
    let Ok(paths) = std::str::from_utf8(&paths) else {
        return false;
    };
    let paths: Vec<&str> = paths.lines().collect();
    let [root, git_dir, common] = paths.as_slice() else {
        return false;
    };
    if ![root, git_dir, common]
        .iter()
        .all(|path| path_survives(Path::new(path), removed))
    {
        return false;
    }
    let Some(config) = probe.output(&[
        "--no-pager",
        "config",
        "--includes",
        "--show-origin",
        "--null",
        "--list",
    ]) else {
        return false;
    };
    let Ok(config) = std::str::from_utf8(&config) else {
        return false;
    };
    let mut records = config.split_terminator('\0');
    let mut attribute_sensitive = false;
    while let Some(origin) = records.next() {
        let (Some(path), Some(record)) = (origin.strip_prefix("file:"), records.next()) else {
            return false;
        };
        let key = record.split_once('\n').map_or(record, |(key, _)| key);
        let key = key.to_ascii_lowercase();
        let origin = Path::new(root).join(path);
        if key.is_empty() || !path_survives(&origin, removed) {
            return false;
        }
        // `--includes` lists the files an applicable include reads as origins
        // of their own, but not an include whose condition does not hold or
        // whose target is missing. The target must survive either way.
        if (key == "include.path" || (key.starts_with("includeif.") && key.ends_with(".path")))
            && !include_survives(
                &origin,
                record.split_once('\n').map(|(_, value)| value),
                &probe.home,
                removed,
            )
        {
            return false;
        }
        attribute_sensitive |= key.starts_with("filter.") || key.starts_with("diff.");
        // A configured attributes filename must survive exactly as Git
        // decodes it, including any trailing whitespace.
        if key == "core.attributesfile"
            && !attributes_file_survives(
                record.split_once('\n').map(|(_, value)| value),
                &probe.home,
                removed,
            )
        {
            return false;
        }
    }
    // Implicit attributes files can override a filter or diff driver even
    // when no core.attributesFile value was configured. Use the same paths
    // Git reports to the read proof; older Git that cannot identify them
    // leaves an attribute-sensitive cleanup reviewed.
    if attribute_sensitive {
        if ![
            Path::new(git_dir).join("info/attributes"),
            Path::new(common).join("info/attributes"),
        ]
        .iter()
        .all(|path| optional_path_survives(path, removed))
            || !optional_path_survives(&probe.default_global_attributes_path(), removed)
        {
            return false;
        }
        for variable in ["GIT_ATTR_GLOBAL", "GIT_ATTR_SYSTEM"] {
            let Some(bytes) = probe.output(&["--no-pager", "var", variable]) else {
                return false;
            };
            let Ok(value) = std::str::from_utf8(&bytes) else {
                return false;
            };
            let Some(value) = value.strip_suffix('\n') else {
                return false;
            };
            let value = value.strip_suffix('\r').unwrap_or(value);
            if value.contains(['\0', '\r', '\n'])
                || (!value.is_empty() && !optional_path_survives(Path::new(value), removed))
            {
                return false;
            }
        }
    }
    true
}

/// An attributes file that does not exist today cannot be taken away, and one
/// that does must sit outside every removed path.
pub(super) fn attributes_file_survives(
    value: Option<&str>,
    home: &Path,
    removed: &[PathBuf],
) -> bool {
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return false;
    };
    let path = match value.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None => PathBuf::from(value),
    };
    optional_path_survives(&path, removed)
}

fn optional_path_survives(path: &Path, removed: &[PathBuf]) -> bool {
    if !path.is_absolute() {
        return false;
    }
    match path.symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        _ => path_survives(path, removed),
    }
}

/// Refuse a missing, symlinked or removed source, including an ancestor
/// traversed to reach it. A symlink chain can pass through a removed entry
/// even when its final target is outside the cleanup.
pub(super) fn path_survives(path: &Path, removed: &[PathBuf]) -> bool {
    path.is_absolute()
        && path.ancestors().all(|part| {
            part.symlink_metadata()
                .is_ok_and(|metadata| !metadata.file_type().is_symlink())
                && std::fs::canonicalize(part)
                    .is_ok_and(|canonical| !removed.iter().any(|root| canonical.starts_with(root)))
        })
}

/// The file an `include.path` value names: `~/` is the home directory, a
/// relative value is read from the directory of the file holding the
/// directive. `~user/` and `%(prefix)/` forms are not modelled.
fn include_survives(origin: &Path, value: Option<&str>, home: &Path, removed: &[PathBuf]) -> bool {
    let Some(value) = value.filter(|value| !value.is_empty() && !value.contains('\0')) else {
        return false;
    };
    let target = if let Some(rest) = value.strip_prefix("~/") {
        home.join(rest)
    } else if value.starts_with('~') || value.starts_with("%(") {
        return false;
    } else if Path::new(value).is_absolute() {
        PathBuf::from(value)
    } else {
        let Some(directory) = origin.parent() else {
            return false;
        };
        directory.join(value)
    };
    if !target.is_absolute() {
        return false;
    }
    match target.symlink_metadata() {
        // Git skips a missing include, so a missing one is harmless unless
        // the path runs into a removed entry, directly or through a link.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            !missing_path_under_removed(&target, removed)
        }
        _ => path_survives(&target, removed),
    }
}

/// Resolve the nearest existing ancestor of a path that is not there yet and
/// ask whether the rest of the path lands under a removed entry.
fn missing_path_under_removed(path: &Path, removed: &[PathBuf]) -> bool {
    if removed.iter().any(|root| path.starts_with(root)) {
        return true;
    }
    path.ancestors().any(|ancestor| {
        let Ok(canonical) = std::fs::canonicalize(ancestor) else {
            return false;
        };
        let Ok(rest) = path.strip_prefix(ancestor) else {
            return true;
        };
        let resolved = canonical.join(rest);
        removed.iter().any(|root| resolved.starts_with(root))
    })
}
