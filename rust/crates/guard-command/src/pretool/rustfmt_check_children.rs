//! The child modules `rustfmt --check` reads.
//!
//! With `--check`, rustfmt writes nothing: it reads each file operand and
//! every out-of-line child module the operand declares, then prints a diff.
//! An in-place format must refuse children because it would rewrite them
//! without a write proof, but a check only reads them. The read is safe when
//! every child rustfmt can reach is an ordinary Rust source below the
//! operand's own directory. A `#[path]` attribute (bare or inside
//! `cfg_attr`) can point a child anywhere, a symlink can do the same, and an
//! out-of-line child inside an inline module resolves below a directory this
//! screen does not model, so any of them keeps the command reviewed.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_FILES: usize = 64;
const MAX_SOURCE_BYTES: u64 = 1024 * 1024;
const ROOT_FILE_STEMS: [&str; 3] = ["mod", "lib", "main"];

/// True when every child module `rustfmt --check` reads from `target` is a
/// regular, non-symlinked `.rs` file below `target`'s directory.
pub(super) fn check_reads_only_local_children(target: &Path) -> bool {
    let Ok(target) = target.canonicalize() else {
        return false;
    };
    let Some(root) = target.parent().map(Path::to_path_buf) else {
        return false;
    };
    let mut pending = vec![target];
    let mut seen = HashSet::new();
    while let Some(file) = pending.pop() {
        if !seen.insert(file.clone()) {
            continue;
        }
        if seen.len() > MAX_FILES {
            return false;
        }
        let Some(source) = read_source(&file) else {
            return false;
        };
        let Some(children) = plain_children(&source) else {
            return false;
        };
        for name in children {
            for candidate in candidates(&file, &name) {
                match local_child(&candidate, &root) {
                    Some(true) => pending.push(candidate),
                    Some(false) => {}
                    None => return false,
                }
            }
        }
    }
    true
}

fn read_source(path: &Path) -> Option<String> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_SOURCE_BYTES {
        return None;
    }
    let mut source = String::new();
    let read = crate::pretool::regular_file::open_regular(path)
        .and_then(|file| file.take(MAX_SOURCE_BYTES + 1).read_to_string(&mut source))
        .ok()?;
    (read as u64 <= MAX_SOURCE_BYTES).then_some(source)
}

/// Where rustfmt may look for child `name` of `file`. A file given on the
/// command line is a root, whose children sit beside it; a non-root file
/// keeps them in a directory named after its stem. Both are checked.
fn candidates(file: &Path, name: &str) -> Vec<PathBuf> {
    let Some(directory) = file.parent() else {
        return Vec::new();
    };
    let mut directories = vec![directory.to_path_buf()];
    if let Some(stem) = file.file_stem().and_then(|stem| stem.to_str()) {
        if !ROOT_FILE_STEMS.contains(&stem) {
            directories.push(directory.join(stem));
        }
    }
    directories
        .into_iter()
        .flat_map(|directory| {
            [
                directory.join(format!("{name}.rs")),
                directory.join(name).join("mod.rs"),
            ]
        })
        .collect()
}

/// `Some(true)` for a regular file below `root` with no symlink on the way,
/// `Some(false)` when nothing is there, `None` for anything else.
fn local_child(candidate: &Path, root: &Path) -> Option<bool> {
    match std::fs::symlink_metadata(candidate) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return candidate.parent().map_or(Some(false), |parent| {
                no_symlink_below(parent, root).then_some(false)
            });
        }
        Err(_) => return None,
        Ok(metadata) if !metadata.is_file() => return None,
        Ok(_) => {}
    }
    let canonical = candidate.canonicalize().ok()?;
    (canonical == candidate && canonical.starts_with(root)).then_some(true)
}

/// A missing child is harmless only if no symlinked directory on its path
/// could make it appear elsewhere; a missing directory is fine.
fn no_symlink_below(directory: &Path, root: &Path) -> bool {
    let mut current = directory;
    while current != root {
        match std::fs::symlink_metadata(current) {
            Ok(metadata) if metadata.file_type().is_symlink() => return false,
            Ok(_) | Err(_) => {}
        }
        let Some(parent) = current.parent() else {
            return false;
        };
        current = parent;
    }
    true
}

/// The names of the out-of-line children `source` declares, or `None` when
/// any declaration is ambiguous, redirected by an attribute, or nested in an
/// inline module. Text inside strings and comments is treated as code, which
/// can only add names or refuse.
fn plain_children(source: &str) -> Option<Vec<String>> {
    if redirecting_attribute(source) {
        return None;
    }
    let identifier = |character: char| character.is_alphanumeric() || character == '_';
    let mut out_of_line = Vec::new();
    let mut inline = false;
    for (start, _) in source.match_indices("mod") {
        if source[..start].chars().next_back().is_some_and(identifier) {
            continue;
        }
        let after_keyword = start + 3;
        let after = source.get(after_keyword..)?;
        if !after.starts_with(char::is_whitespace)
            && !after.starts_with("//")
            && !after.starts_with("/*")
        {
            continue;
        }
        let name_start = super::rustfmt_writes::skip_trivia(source, after_keyword)?;
        let rest = &source[name_start..];
        let name_end = rest
            .find(|character: char| !(identifier(character) || character == '#'))
            .unwrap_or(rest.len());
        let name = &rest[..name_end];
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return None;
        }
        let next = super::rustfmt_writes::skip_trivia(source, name_start + name_end)?;
        match source[next..].chars().next() {
            Some('{') => inline = true,
            Some(';') => out_of_line.push(name.to_string()),
            _ => return None,
        }
    }
    (!(inline && !out_of_line.is_empty())).then_some(out_of_line)
}

/// Any `#[path ...]` or `#[cfg_attr ...]` (outer or inner attribute).
fn redirecting_attribute(source: &str) -> bool {
    source.match_indices('#').any(|(start, _)| {
        let mut offset = start + 1;
        if source[offset..].starts_with('!') {
            offset += 1;
        }
        let Some(open) = super::rustfmt_writes::skip_trivia(source, offset) else {
            return true;
        };
        if !source[open..].starts_with('[') {
            return false;
        }
        let Some(name_start) = super::rustfmt_writes::skip_trivia(source, open + 1) else {
            return true;
        };
        let rest = &source[name_start..];
        let name_end = rest
            .find(|character: char| !(character.is_alphanumeric() || character == '_'))
            .unwrap_or(rest.len());
        matches!(&rest[..name_end], "path" | "cfg_attr")
    })
}

#[cfg(test)]
#[path = "rustfmt_check_children_tests.rs"]
mod tests;
