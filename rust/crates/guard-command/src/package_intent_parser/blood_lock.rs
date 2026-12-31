//! Blood's lock file, read as text, and the projects around a folder. Guard
//! never evaluates a file of a project.
use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

pub(crate) const MAX_LOCK_BYTES: u64 = 4 * 1024 * 1024;

/// One entry of a Blood lock file. Folders of the project have no `url`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LockEntry {
    pub name: String,
    pub url: Option<String>,
    /// The value of `ref`, such as `refs/tags/v1.0.0`.
    pub reference: Option<String>,
    pub commit: Option<String>,
    pub hash: Option<String>,
    pub path: Option<String>,
}

/// Other tools also name a file `package.lock`. Blood's starts with `Lock {`.
pub(crate) fn is_lock(text: &str) -> bool {
    text.trim_start_matches('\u{feff}')
        .trim_start()
        .strip_prefix("Lock")
        .is_some_and(|rest| rest.trim_start().starts_with('{'))
}

/// Every entry, or `None` when the file is not a lock Guard can read in full.
pub(crate) fn lock_entries(text: &str) -> Option<Vec<LockEntry>> {
    static LOCK: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?s)^\s*Lock\s*\{\s*deps\s*:\s*\[(.*)\]\s*\}\s*$").unwrap());
    static NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*LockedDep\s*\{\s*name\s*:\s*"([A-Za-z0-9_.-]+)""#).unwrap()
    });
    static HASH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?m)(?:^|[,{])[ \t]*hash\s*:\s*"(blake3:[a-f0-9]{64})""#).unwrap()
    });
    static FIELD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?m)(?:^|[,{])[ \t]*(url|ref|commit|rev|path)\s*:\s*"([^"\\\n]*)""#).unwrap()
    });
    static ADDRESS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?m)(?:^|[,{])\s*url\s*:").unwrap());
    let text = super::without_comments(text);
    let lock = LOCK.captures(text.trim_start_matches('\u{feff}'))?;
    let mut entries = lock[1].trim();
    let mut found = Vec::new();
    while !entries.is_empty() {
        let (block, rest) = entries.split_once('}')?;
        let name = NAME.captures(block)?;
        if block.matches('{').count() != 1 {
            return None;
        }
        entries = rest.trim_start().trim_start_matches(',').trim_start();
        let mut hashes = HASH.captures_iter(block);
        let hash = hashes
            .next()
            .filter(|_| hashes.next().is_none())
            .map(|h| h[1].to_owned());
        let field = |key: &str| {
            FIELD
                .captures_iter(block)
                .find(|c| &c[1] == key)
                .map(|c| c[2].to_owned())
                .filter(|value| !value.is_empty())
        };
        let url = field("url");
        // An address Guard cannot read is not a folder of the project.
        if url.is_none() && ADDRESS.is_match(block) {
            return None;
        }
        found.push(LockEntry {
            name: name[1].to_owned(),
            url,
            reference: field("ref"),
            // Older locks name the commit `rev`.
            commit: field("commit").or_else(|| field("rev")),
            hash,
            path: field("path"),
        });
    }
    Some(found)
}

/// The Blood projects around a folder, the nearest first: every folder up to
/// the root of its repository that holds a Blood project or is that root.
pub(crate) fn enclosing_projects(folder: &Path) -> Vec<PathBuf> {
    let full = folder.canonicalize().unwrap_or_else(|_| folder.to_owned());
    let mut found = Vec::new();
    for dir in full.ancestors().take(32) {
        let root = dir.join(".git").exists();
        if root
            || ["package.blood", "workspace.blood"]
                .iter()
                .any(|name| dir.join(name).is_file())
        {
            found.push(dir.to_owned());
        }
        if root {
            break;
        }
    }
    if found.is_empty() {
        found.push(full);
    }
    found
}
