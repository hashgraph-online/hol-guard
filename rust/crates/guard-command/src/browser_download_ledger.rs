//! BPN-T063: the files a browser Guard started downloaded, so a later shell card says where one
//! came from.
//!
//! The browser relay records each download it hands to the driver in a small ledger in the Guard
//! home. A shell command that runs or opens one of those files is a review whose reason names
//! the file and its source site. The ledger only adds that line and that review: it never allows
//! anything.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::command_model::CommandSegment;

/// The ledger file in the Guard home, one JSON object per line.
pub const LEDGER_FILE: &str = "browser-downloads.v1.jsonl";
/// The most downloads the ledger remembers; the oldest drop first.
const MAX_ENTRIES: usize = 256;
/// A ledger larger than this is not read.
const MAX_LEDGER_BYTES: u64 = 512 * 1024;
/// Programs that run or open the file they are given.
const RUNNERS: &[&str] = &[
    "bash",
    "dash",
    "dpkg",
    "hdiutil",
    "installer",
    "ksh",
    "msiexec",
    "node",
    "open",
    "perl",
    "python",
    "python3",
    "rpm",
    "ruby",
    "sh",
    "xdg-open",
    "zsh",
];

/// One download the relay handed to the driver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadRecord {
    /// Where the driver found the file.
    pub path: PathBuf,
    /// The name the site suggested.
    pub name: String,
    /// The site it came from, when it had one.
    pub site: Option<String>,
    /// Its kind, as a card names it.
    pub kind: String,
    pub size: u64,
}

impl DownloadRecord {
    fn to_line(&self) -> String {
        json!({
            "path": self.path.to_string_lossy(),
            "name": self.name,
            "site": self.site,
            "kind": self.kind,
            "size": self.size,
        })
        .to_string()
    }

    fn from_line(line: &str) -> Option<Self> {
        let value: Value = serde_json::from_str(line).ok()?;
        Some(Self {
            path: PathBuf::from(value.get("path")?.as_str()?),
            name: value.get("name")?.as_str()?.to_owned(),
            site: value.get("site").and_then(Value::as_str).map(str::to_owned),
            kind: value.get("kind")?.as_str()?.to_owned(),
            size: value.get("size")?.as_u64()?,
        })
    }

    /// The line a shell card adds for a command that runs this file.
    pub fn provenance(&self) -> String {
        let site = self.site.as_deref().map_or("an unknown site", |site| {
            site.split_once("://").map_or(site, |(_, host)| host)
        });
        format!(
            "{} is a {} the browser downloaded from {site}.",
            self.name, self.kind
        )
    }
}

fn read(guard_home: &Path) -> Vec<DownloadRecord> {
    let path = guard_home.join(LEDGER_FILE);
    let too_large = fs::metadata(&path).map_or(true, |meta| meta.len() > MAX_LEDGER_BYTES);
    if too_large {
        return Vec::new();
    }
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(DownloadRecord::from_line)
        .collect()
}

/// Adds `entry` to the ledger in `guard_home`, replacing an older record of the same path.
pub fn record(guard_home: &Path, entry: &DownloadRecord) -> io::Result<()> {
    let mut entries = read(guard_home);
    entries.retain(|known| known.path != entry.path);
    entries.push(entry.clone());
    let skip = entries.len().saturating_sub(MAX_ENTRIES);
    let mut text = String::new();
    for known in &entries[skip..] {
        text.push_str(&known.to_line());
        text.push('\n');
    }
    let target = guard_home.join(LEDGER_FILE);
    let staged = guard_home.join(format!("{LEDGER_FILE}.{}.tmp", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&staged)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    fs::rename(&staged, &target)
}

/// The recorded download at `path`, when the file there still has the recorded size.
pub fn find(guard_home: &Path, path: &Path) -> Option<DownloadRecord> {
    let real = fs::canonicalize(path).ok()?;
    let size = fs::metadata(&real).ok()?.len();
    read(guard_home).into_iter().rev().find(|known| {
        fs::canonicalize(&known.path).ok().as_ref() == Some(&real) && known.size == size
    })
}

/// The first recorded download a segment runs: its executable, or a file a runner is given.
pub fn segment_download(
    guard_home: &Path,
    cwd: Option<&Path>,
    segments: &[CommandSegment],
) -> Option<DownloadRecord> {
    if !guard_home.join(LEDGER_FILE).is_file() {
        return None;
    }
    let resolve = |word: &str| {
        let path = Path::new(word);
        match (path.is_absolute(), cwd) {
            (true, _) => Some(path.to_path_buf()),
            (false, Some(cwd)) => Some(cwd.join(path)),
            (false, None) => None,
        }
    };
    segments.iter().find_map(|segment| {
        let executable = segment.executable.as_deref()?;
        let runs = |word: &str| resolve(word).and_then(|path| find(guard_home, &path));
        if executable.contains('/') {
            if let Some(found) = runs(executable) {
                return Some(found);
            }
        }
        let program = executable.rsplit('/').next().unwrap_or(executable);
        if !RUNNERS.contains(&program) {
            return None;
        }
        segment
            .arguments
            .iter()
            .filter(|word| !word.starts_with('-'))
            .find_map(|word| runs(word))
    })
}

#[cfg(test)]
#[path = "browser_download_ledger_tests.rs"]
mod tests;
