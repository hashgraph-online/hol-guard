//! Where a script path written after a `cd` can stand.
//!
//! `cd /tmp/w; cat > g.py <<'PY' ... PY` followed by `python3 g.py` writes
//! and runs one file, yet the hook could not tell where a relative path is
//! once the shell has moved, so it blocked with no approval left to give
//! while the same command with the path written out reached review. A `cd`
//! can fail and leave the shell where it was, so the path is looked at from
//! every folder the shell can be in, and each one has to pass.
use std::path::{Component, Path, PathBuf};

use crate::pretool::PathContext;

use super::{is_ordinary_file_path, process_relative, spelled, unquoted_path, Step};

/// The most folders a text may move through before its script is looked for.
const MOST_FOLDERS: usize = 8;

/// The absolute paths `path` can name at the launch at `index`, or `None`
/// when the hook cannot tell them all, or one leads into `/proc` or `/dev`.
///
/// Where no `cd` stands between the write and the launch, both of them use the
/// same one of these paths. Otherwise [`same_file`] says that they do when
/// every `cd` works, and each of these paths still has to pass.
pub(super) fn places(
    path: &str,
    steps: &[Step],
    index: usize,
    context: PathContext<'_>,
) -> Option<Vec<PathBuf>> {
    // Joined to a Windows folder, `/dev/fd/3` would gain that folder's drive
    // and look like an ordinary file, so the words are read as written.
    if process_relative(&spelled(Path::new(path))) {
        return None;
    }
    let places = if Path::new(path).is_absolute() {
        vec![PathBuf::from(path)]
    } else {
        folders(steps, index, context)?
            .all
            .iter()
            .map(|folder| folder.join(path))
            .collect()
    };
    places
        .iter()
        .all(|place| is_ordinary_file_path(place))
        .then_some(places)
}

/// Every folder the shell can be in at the step at `index`, or `None` when the
/// hook cannot tell them all.
pub(super) fn standing(
    steps: &[Step],
    index: usize,
    context: PathContext<'_>,
) -> Option<Vec<PathBuf>> {
    Some(folders(steps, index, context)?.all)
}

/// Whether the path the step at `write` writes and the one the step at
/// `launch` runs are the same file when every `cd` before them works, as in
/// `cat > /tmp/w/g.py ...; cd /tmp/w; python3 g.py`.
pub(super) fn same_file(
    steps: &[Step],
    write: usize,
    written: &str,
    launch: usize,
    run: &str,
    context: PathContext<'_>,
) -> bool {
    let full = |path: &str, index: usize| {
        if Path::new(path).is_absolute() {
            return Some(PathBuf::from(path));
        }
        Some(folders(steps, index, context)?.last.join(path))
    };
    full(written, write).is_some_and(|written| full(run, launch) == Some(written))
}

/// The folders the shell can be in at one step.
struct Folders {
    /// Every one of them, the one it starts in included: each `cd` before the
    /// step may have worked or not.
    all: Vec<PathBuf>,
    /// The one it is in when every `cd` worked.
    last: PathBuf,
}

fn folders(steps: &[Step], index: usize, context: PathContext<'_>) -> Option<Folders> {
    let start = PathBuf::from(context.cwd?);
    let mut found = Folders {
        all: vec![start.clone()],
        last: start,
    };
    // Any `cd` word counts, not only a leading one: `builtin cd`,
    // `command cd`, `time cd` and `DIR=x cd` change directory too.
    let moves = |step: &Step| {
        step.words
            .iter()
            .any(|word| matches!(word.as_str(), "cd" | "pushd" | "popd"))
    };
    if !steps.iter().any(moves) {
        return Some(found);
    }
    // A loop can take the same relative step any number of times.
    if steps.iter().any(|step| step.repeats) {
        return None;
    }
    for step in steps[..index].iter().filter(|step| moves(step)) {
        let [program, operand] = step.words.as_slice() else {
            return None;
        };
        if program != "cd" {
            return None;
        }
        let target = target(operand, context)?;
        if process_relative(&spelled(&target)) {
            return None;
        }
        found.last.push(&target);
        for at in 0..found.all.len() {
            let folder = found.all[at].join(&target);
            if !found.all.contains(&folder) {
                found.all.push(folder);
            }
        }
        if found.all.len() > MOST_FOLDERS {
            return None;
        }
    }
    Some(found)
}

/// The folder a `cd` names: a plain path, or one below the home folder the
/// shell is shown to use. `..` is taken from the text by the shell and from
/// the links on the way by the reads here, so it is not one of these, and
/// neither is a name `CDPATH` could send elsewhere.
fn target(operand: &str, context: PathContext<'_>) -> Option<PathBuf> {
    let quoted = operand.starts_with('"') && operand.ends_with('"') && operand.len() > 1;
    let bare = if quoted {
        &operand[1..operand.len() - 1]
    } else {
        operand
    };
    let below_home = bare
        .strip_prefix("$HOME")
        .or_else(|| bare.strip_prefix('~').filter(|_| !quoted));
    let folder = match below_home {
        Some(rest) => {
            let home = context.home_dir.filter(|_| context.shell_home_matches)?;
            if !rest.is_empty() && !rest.starts_with('/') {
                return None;
            }
            // More than one slash still leads below the home folder, while a
            // path joined with a leading one would start at the root.
            match rest.trim_start_matches('/') {
                "" => PathBuf::from(home),
                rest => Path::new(home).join(plain(rest)?),
            }
        }
        None => PathBuf::from(plain(operand)?),
    };
    // On Windows `/tmp/x` and `C:x` name a folder of the shell's own choosing,
    // not one on the drive the hook runs on.
    let elsewhere =
        folder.has_root() || matches!(folder.components().next(), Some(Component::Prefix(_)));
    if elsewhere && !folder.is_absolute() {
        return None;
    }
    let found = folder.is_absolute() || folder.starts_with(".") || context.cdpath_unset;
    found.then_some(folder)
}

/// A plain path that never climbs.
fn plain(word: &str) -> Option<String> {
    unquoted_path(word).filter(|path| path.split('/').all(|part| part != ".."))
}

#[cfg(test)]
#[path = "native_command_unmodeled_written_folders_tests.rs"]
mod tests;
