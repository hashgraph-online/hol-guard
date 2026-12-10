//! The child modules `rustfmt --check` reads.
//!
//! With `--check`, rustfmt writes nothing: it reads each file operand and
//! every out-of-line child module the operand declares, then prints a diff.
//! An in-place format must refuse children because it would rewrite them
//! without a write proof, but a check only reads them. The read is safe when
//! every child rustfmt can reach is an ordinary Rust source below the
//! operand's own directory. A `#[path]` attribute (bare or inside
//! `cfg_attr`, raw-spelled or not) can point a child anywhere, a symlink can
//! do the same, and an out-of-line child inside any braces (an inline module,
//! a function, a macro) resolves below a directory this screen does not
//! model, so any of them keeps the command reviewed.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_FILES: usize = 64;
const MAX_SOURCE_BYTES: u64 = 1024 * 1024;
const ROOT_FILE_STEMS: [&str; 2] = ["lib", "main"];
/// Marks a byte inside a comment or literal in `brace_depths`.
const NOT_CODE: u16 = u16::MAX;

/// True when every child module `rustfmt --check` reads from `target` is a
/// regular, non-symlinked `.rs` file below `target`'s directory.
pub(super) fn check_reads_only_local_children(target: &Path) -> bool {
    let Ok(target) = target.canonicalize() else {
        return false;
    };
    let Some(root) = target.parent().map(Path::to_path_buf) else {
        return false;
    };
    let mut pending = vec![(target, true)];
    let mut seen = HashSet::new();
    while let Some((file, operand)) = pending.pop() {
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
            for candidate in candidates(&file, operand, &name) {
                match local_child(&candidate, &root) {
                    Some(true) => pending.push((candidate, false)),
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
/// keeps them in a directory named after its stem. Both are checked, except
/// that `mod.rs`, and a `lib.rs` or `main.rs` operand, keep children beside
/// them only. A `lib.rs` or `main.rs` reached as a child (`mod main;`) is an
/// ordinary module, so its stem directory is checked too.
fn candidates(file: &Path, operand: bool, name: &str) -> Vec<PathBuf> {
    let Some(directory) = file.parent() else {
        return Vec::new();
    };
    let mut directories = vec![directory.to_path_buf()];
    if let Some(stem) = file.file_stem().and_then(|stem| stem.to_str()) {
        if stem != "mod" && !(operand && ROOT_FILE_STEMS.contains(&stem)) {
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
/// any declaration is ambiguous, redirected by an attribute, or nested inside
/// braces. `mod` and `#` inside comments and literals are skipped.
fn plain_children(source: &str) -> Option<Vec<String>> {
    let depths = brace_depths(source)?;
    if redirecting_attribute(source, &depths) {
        return None;
    }
    let identifier = |character: char| character.is_alphanumeric() || character == '_';
    let mut out_of_line = Vec::new();
    for (start, _) in source.match_indices("mod") {
        if depths[start] == NOT_CODE || source[..start].chars().next_back().is_some_and(identifier)
        {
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
            Some('{') => {}
            Some(';') if depths[start] == 0 => out_of_line.push(name.to_string()),
            _ => return None,
        }
    }
    Some(out_of_line)
}

/// The brace depth of every byte of `source`, `NOT_CODE` inside comments and
/// string, byte-string, raw-string and character literals, or `None` when a
/// comment or literal is unterminated, the braces do not balance, or the
/// file starts with a shebang line, which rustc strips before lexing.
fn brace_depths(source: &str) -> Option<Vec<u16>> {
    let body = source.strip_prefix('\u{feff}').unwrap_or(source);
    if body.starts_with("#!") {
        let offset = source.len() - body.len() + 2;
        let next = super::rustfmt_writes::skip_trivia(source, offset)?;
        if !source[next..].starts_with('[') {
            return None;
        }
    }
    let bytes = source.as_bytes();
    let mut depths = vec![NOT_CODE; bytes.len()];
    let mut depth: u16 = 0;
    let mut index = 0;
    while index < bytes.len() {
        let end = literal_or_comment_end(source, index)?;
        if end > index {
            index = end;
            continue;
        }
        depths[index] = depth;
        match bytes[index] {
            b'{' => depth = depth.checked_add(1).filter(|depth| *depth < NOT_CODE)?,
            b'}' => depth = depth.checked_sub(1)?,
            _ => {}
        }
        index += 1;
    }
    (depth == 0).then_some(depths)
}

/// The end of the comment or literal starting at `index`, `index` itself
/// when none starts there, or `None` when it never ends.
fn literal_or_comment_end(source: &str, index: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let rest = &bytes[index..];
    if rest.starts_with(b"//") {
        return Some(
            rest.iter()
                .position(|byte| *byte == b'\n')
                .map_or(bytes.len(), |end| index + end),
        );
    }
    if rest.starts_with(b"/*") {
        let mut nesting = 0usize;
        let mut at = index;
        while at < bytes.len() {
            if bytes[at..].starts_with(b"/*") {
                nesting += 1;
                at += 2;
            } else if bytes[at..].starts_with(b"*/") {
                nesting -= 1;
                at += 2;
                if nesting == 0 {
                    return Some(at);
                }
            } else {
                at += 1;
            }
        }
        return None;
    }
    let identifier_before =
        |at: usize| at > 0 && (bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_');
    if rest.first() == Some(&b'r') && !identifier_before(index)
        || rest.starts_with(b"br") && !identifier_before(index)
        || rest.starts_with(b"cr") && !identifier_before(index)
    {
        let after_r = index + if rest[0] == b'r' { 1 } else { 2 };
        let hashes = bytes[after_r..]
            .iter()
            .take_while(|byte| **byte == b'#')
            .count();
        if bytes.get(after_r + hashes) == Some(&b'"') {
            // A non-ASCII character before the prefix may be an identifier
            // character or Unicode whitespace; refuse rather than guess.
            if index > 0 && bytes[index - 1] >= 0x80 {
                return None;
            }
            let closing = format!("\"{}", "#".repeat(hashes)).into_bytes();
            let body = after_r + hashes + 1;
            return bytes[body..]
                .windows(closing.len())
                .position(|window| window == closing.as_slice())
                .map(|end| body + end + closing.len());
        }
    }
    if rest.first() == Some(&b'"') {
        let mut at = index + 1;
        while at < bytes.len() {
            match bytes[at] {
                b'\\' => at += 2,
                b'"' => return Some(at + 1),
                _ => at += 1,
            }
        }
        return None;
    }
    if rest.first() == Some(&b'\'') {
        if rest.get(1) == Some(&b'\\') {
            let close = bytes
                .get(index + 3..)?
                .iter()
                .position(|byte| *byte == b'\'')?;
            return Some(index + 3 + close + 1);
        }
        let width = source[index + 1..].chars().next().map_or(0, char::len_utf8);
        if width > 0 && bytes.get(index + 1 + width) == Some(&b'\'') {
            return Some(index + 2 + width);
        }
    }
    Some(index)
}

/// Any `#[path ...]` or `#[cfg_attr ...]` (outer or inner attribute) outside
/// comments and literals. Skipping those keeps the scan linear.
fn redirecting_attribute(source: &str, depths: &[u16]) -> bool {
    source.match_indices('#').any(|(start, _)| {
        if depths[start] == NOT_CODE {
            return false;
        }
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
        let rest = rest.strip_prefix("r#").unwrap_or(rest);
        let name_end = rest
            .find(|character: char| !(character.is_alphanumeric() || character == '_'))
            .unwrap_or(rest.len());
        matches!(&rest[..name_end], "path" | "cfg_attr")
    })
}

#[cfg(test)]
#[path = "rustfmt_check_children_tests.rs"]
mod tests;
