//! A home or absolute shell script whose whole body runs its arguments.
//!
//! Job wrappers such as `~/.local/bin/run-queued -- node <entry> --ci` are
//! plain `sh` scripts that drop a leading `--` and `exec` the rest. Windows
//! runs a contained core with no shell, so the script itself cannot run there;
//! the run it stands for is the command after it. A script is read as such a
//! launcher only when its body is exactly that passthrough, so any script that
//! does anything else keeps the review the bare script gets.

use std::path::{Component, Path, PathBuf};

/// A launcher larger than this is not the two-line passthrough.
const MAX_LAUNCHER_BYTES: u64 = 4096;

const SHEBANGS: [&str; 4] = [
    "#!/bin/sh",
    "#!/usr/bin/env sh",
    "#!/bin/bash",
    "#!/usr/bin/env bash",
];

const SHIFT: &str = "[ \"$1\" = \"--\" ] && shift";
const EXEC: &str = "exec \"$@\"";

/// The file a launcher word names: `~/<path>` under `home`, or an absolute
/// path. A `..` step or any other spelling names no launcher.
fn launcher_path(word: &str, home: Option<&str>) -> Option<PathBuf> {
    let path = match word.strip_prefix("~/") {
        Some(rest) => {
            let rest = Path::new(rest);
            if rest.as_os_str().is_empty()
                || !rest
                    .components()
                    .all(|component| matches!(component, Component::Normal(_)))
            {
                return None;
            }
            Path::new(home?).join(rest)
        }
        None => {
            let path = PathBuf::from(word);
            if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
                return None;
            }
            path
        }
    };
    Some(path)
}

/// Whether the script drops a leading `--` before it runs its arguments, or
/// `None` when the file is not exactly a passthrough launcher.
fn passthrough_shift(path: &Path) -> Option<bool> {
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_LAUNCHER_BYTES {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    let mut lines = text.lines().map(str::trim_end);
    let shebang = lines.next()?;
    if !SHEBANGS.contains(&shebang) {
        return None;
    }
    let body: Vec<&str> = lines
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    match body.as_slice() {
        [EXEC] => Some(false),
        [SHIFT, EXEC] => Some(true),
        _ => None,
    }
}

/// The command a passthrough launcher at `argv[0]` runs, or `None` when
/// `argv[0]` is no such launcher or the rest names no command.
///
/// A `--` is dropped only by a launcher that drops it; a launcher without the
/// shift line would run `--` as the program, so that spelling is refused.
pub fn wrapped(argv: &[String], home: Option<&str>) -> Option<Vec<String>> {
    let (program, rest) = argv.split_first()?;
    let shift = passthrough_shift(&launcher_path(program, home)?)?;
    let rest = match rest.split_first() {
        Some((first, after)) if first == "--" => {
            if !shift {
                return None;
            }
            after
        }
        _ => rest,
    };
    let (command, _) = rest.split_first()?;
    if command.is_empty() || command.starts_with('-') {
        return None;
    }
    Some(rest.to_vec())
}

#[cfg(test)]
#[path = "passthrough_launcher_tests.rs"]
mod tests;
