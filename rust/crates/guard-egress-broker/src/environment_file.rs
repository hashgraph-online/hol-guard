//! Workspace environment files, as the resident reads them for a box
//! (GSB-T191).
//!
//! A box cannot read `.env` or `.env.local`: they are secret-class paths. The
//! resident reads them on the host instead, and each value reaches the box's
//! processes by injection, as a placeholder the broker exchanges at a bound
//! destination or as a leased value the broker's filter knows. This module
//! only reads and parses; what each value becomes is the caller's decision.
//!
//! The reader follows no link and takes only a regular file of this user's
//! with a single link, so a name planted in the workspace cannot turn the
//! resident's read into a read of some other file. The grammar is the common
//! subset dotenv loaders share: `NAME=value`, an optional `export `, single
//! quotes taken literally, double quotes with `\n`, `\"` and `\\`, and a
//! ` #` comment after an unquoted value. A line the subset does not cover is
//! skipped, never guessed at.

use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The files read, in order; a later file's value wins.
pub const FILES: &[&str] = &[".env", ".env.local"];
/// The largest file read.
pub const MAX_FILE_BYTES: u64 = 64 * 1024;
/// The most variables taken from all files together.
pub const MAX_ENTRIES: usize = 256;
const MAX_NAME_BYTES: usize = 128;
/// The longest value taken.
pub const MAX_VALUE_BYTES: usize = 8 * 1024;

/// One variable. The value is wiped when dropped and never printed.
pub struct Entry {
    pub name: String,
    pub value: Zeroizing<String>,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Entry")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// What the workspace's files hold, and a digest of their bytes: a session
/// whose files changed is opened afresh.
#[derive(Debug, Default)]
pub struct Files {
    pub entries: Vec<Entry>,
    pub digest: [u8; 32],
}

/// Read and parse the workspace's environment files.
pub fn read(workspace: &Path) -> Files {
    let mut hasher = Sha256::new();
    let mut entries: Vec<Entry> = Vec::new();
    for name in FILES {
        hasher.update(name.as_bytes());
        let Some(text) = read_owned(&workspace.join(name)) else {
            hasher.update([0]);
            continue;
        };
        hasher.update([1]);
        hasher.update((text.len() as u64).to_be_bytes());
        hasher.update(text.as_bytes());
        for entry in parse(&text) {
            entries.retain(|held| held.name != entry.name);
            if entries.len() < MAX_ENTRIES {
                entries.push(entry);
            }
        }
    }
    Files {
        entries,
        digest: hasher.finalize().into(),
    }
}

/// The variables `text` sets, in order. A name set twice keeps its last value.
pub fn parse(text: &str) -> Vec<Entry> {
    let mut entries: Vec<Entry> = Vec::new();
    for line in text.lines() {
        let Some(entry) = parse_line(line) else {
            continue;
        };
        entries.retain(|held| held.name != entry.name);
        if entries.len() < MAX_ENTRIES {
            entries.push(entry);
        }
    }
    entries
}

fn parse_line(line: &str) -> Option<Entry> {
    let line = line.trim_start();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let line = line.strip_prefix("export ").map_or(line, str::trim_start);
    let (name, rest) = line.split_once('=')?;
    let name = name.trim_end();
    if !valid_name(name) {
        return None;
    }
    let trimmed = rest.trim_start();
    // `NAME= # note` is an empty value and a comment; `NAME=#text` is a value.
    let value = if trimmed.starts_with('#') && trimmed.len() < rest.len() {
        Zeroizing::new(String::new())
    } else {
        value(trimmed)?
    };
    (value.len() <= MAX_VALUE_BYTES).then(|| Entry {
        name: name.to_owned(),
        value,
    })
}

/// A shell variable name: a letter or `_`, then letters, digits or `_`.
pub fn valid_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= MAX_NAME_BYTES
        && bytes
            .next()
            .is_some_and(|first| first == b'_' || first.is_ascii_alphabetic())
        && bytes.all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
}

fn value(raw: &str) -> Option<Zeroizing<String>> {
    if let Some(rest) = raw.strip_prefix('\'') {
        let (inner, after) = rest.split_once('\'')?;
        return trailing_ok(after).then(|| Zeroizing::new(inner.to_owned()));
    }
    if let Some(rest) = raw.strip_prefix('"') {
        let mut out = Zeroizing::new(String::new());
        let mut chars = rest.char_indices();
        while let Some((index, character)) = chars.next() {
            match character {
                '"' => return trailing_ok(&rest[index + 1..]).then_some(out),
                '\\' => match chars.next()?.1 {
                    'n' => out.push('\n'),
                    other @ ('"' | '\\') => out.push(other),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                },
                other => out.push(other),
            }
        }
        // No closing quote: a multi-line value this grammar does not cover.
        return None;
    }
    let end = raw.find(" #").unwrap_or(raw.len());
    Some(Zeroizing::new(raw[..end].trim_end().to_owned()))
}

/// After a closing quote only space and a comment may follow.
fn trailing_ok(after: &str) -> bool {
    let after = after.trim_start();
    after.is_empty() || after.starts_with('#')
}

/// The file's text, when it is a regular file of this user's with one link,
/// within the cap. A link is not followed.
fn read_owned(path: &Path) -> Option<Zeroizing<String>> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 || metadata.uid() != nix::unistd::geteuid().as_raw() {
            return None;
        }
    }
    let mut text = Zeroizing::new(String::new());
    file.take(MAX_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() as u64 <= MAX_FILE_BYTES).then_some(text)
}

#[cfg(test)]
#[path = "environment_file_tests.rs"]
mod tests;
