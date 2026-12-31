//! What the files of a Blood project say about its packages.
use super::{LOCK, MANIFESTS};
use crate::blood_free_list::{compiler_version, same_commit};
use crate::blood_releases::source_address;
use crate::package_intent_common::{resolve_path_within_workspace, PackageIntentTarget};
use crate::package_intent_parser::blood::{
    is_lock, lock_entries, locked_target, manifest_targets, without_comments, LockEntry,
    MAX_LOCK_BYTES,
};
use crate::package_intent_parser::read_bounded;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Blood's own packages come from the repository of the language.
const OFFICIAL: &str = "https://github.com/anomalyco/blood";
const MAX_MANIFEST_BYTES: u64 = 262_144;

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Whether a discovered path takes no part in the check: a `package.lock` of
/// another tool, or a copy inside Blood's own package folder.
pub fn is_unrelated(workspace: &Path, relative: &str) -> bool {
    let name = file_name(relative);
    if name != LOCK && !MANIFESTS.contains(&name) {
        return false;
    }
    if relative.split('/').any(|part| part == ".blood") {
        return true;
    }
    name == LOCK && !names_lock(workspace, relative)
}

/// Whether a `package.lock` is Blood's, told from its first bytes so that size
/// does not hide it. One Guard cannot open counts beside a Blood project.
fn names_lock(workspace: &Path, relative: &str) -> bool {
    let Some(file) = resolve_path_within_workspace(workspace, relative) else {
        return false;
    };
    let mut start = Vec::new();
    match crate::pretool::regular_file::open_regular(&file)
        .and_then(|open| open.take(4096).read_to_end(&mut start))
    {
        Ok(_) => is_lock(&String::from_utf8_lossy(&start)),
        Err(_) => MANIFESTS
            .iter()
            .any(|name| file.with_file_name(name).is_file()),
    }
}

fn read(workspace: &Path, relative: &str, limit: u64) -> Option<String> {
    read_bounded(&resolve_path_within_workspace(workspace, relative)?, limit)
}

/// What the files of a project say about its packages.
#[derive(Default)]
pub(super) struct Contents {
    pub present: bool,
    /// Packages from outside, by address, pinned version, checksum and commit.
    pub outside: BTreeMap<String, Outside>,
    pub versions: BTreeSet<[u32; 3]>,
    pub warnings: Vec<Value>,
}

pub(super) struct Outside {
    pub target: Map<String, Value>,
    pub commit: Option<String>,
}

pub(super) fn warning(code: &str, message: &str, path: Option<&str>) -> Value {
    let mut row = json!({"code": code, "message": message});
    if let Some(path) = path {
        row["path"] = path.into();
    }
    row
}

/// One spelling for the ways a lock names a repository on GitHub.
pub(super) fn github_url(url: &str) -> Option<String> {
    let lower = url.trim().to_ascii_lowercase();
    let rest = ["https://", "http://", "ssh://", "git://"]
        .iter()
        .find_map(|scheme| lower.strip_prefix(scheme))
        .unwrap_or(&lower);
    // Leave out a user name or a token in front of the host.
    let host_end = rest.find('/').unwrap_or(rest.len());
    let rest = rest[..host_end]
        .rfind('@')
        .map_or(rest, |at| &rest[at + 1..]);
    let rest = rest.strip_prefix("www.").unwrap_or(rest);
    let repository = rest
        .strip_prefix("github.com/")
        .or_else(|| rest.strip_prefix("github.com:"))?;
    let repository = repository.trim_end_matches('/');
    let repository = repository.strip_suffix(".git").unwrap_or(repository);
    Some(format!("https://github.com/{repository}"))
}

fn target_map(target: &PackageIntentTarget) -> Map<String, Value> {
    let mut row = Map::new();
    for (key, value) in [
        ("package_name", target.package_name.as_deref()),
        ("raw_spec", Some(target.raw_spec.as_str())),
        ("source_url", target.source_url.as_deref()),
        ("requested_specifier", target.requested_specifier.as_deref()),
        (
            "source_revision_kind",
            target.source_revision_kind.as_deref(),
        ),
        (
            "source_invalid_reason",
            target.source_invalid_reason.as_deref(),
        ),
    ] {
        if let Some(value) = value {
            row.insert(key.to_owned(), value.into());
        }
    }
    row
}

impl Contents {
    pub fn read(workspace: &Path, manifests: &[String], locks: &[String]) -> Self {
        static TOOLCHAIN: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r#"\btoolchain\s*:\s*"(v?\d+\.\d+\.\d+)""#).unwrap());
        let mut contents = Self::default();
        let mut covered: Vec<PathBuf> = Vec::new();
        for path in locks
            .iter()
            .filter(|path| file_name(path) == LOCK && names_lock(workspace, path))
        {
            contents.present = true;
            let text = read(workspace, path, MAX_LOCK_BYTES);
            let Some(entries) = text.as_deref().and_then(lock_entries) else {
                contents.warnings.push(warning(
                    "lockfile_parse_warning",
                    "Guard could not parse package.lock for workspace audit.",
                    Some(path),
                ));
                continue;
            };
            covered.push(Path::new(path).parent().unwrap_or(Path::new("")).to_owned());
            for entry in &entries {
                contents.add_locked(entry);
            }
        }
        for path in manifests
            .iter()
            .filter(|path| MANIFESTS.contains(&file_name(path)))
        {
            contents.present = true;
            let Some(file) = resolve_path_within_workspace(workspace, path) else {
                continue;
            };
            let Some(text) = read_bounded(&file, MAX_MANIFEST_BYTES) else {
                contents.unread(path);
                continue;
            };
            contents.versions.extend(
                TOOLCHAIN
                    .captures(&without_comments(&text))
                    .and_then(|found| compiler_version(&found[1])),
            );
            if file_name(path) != "package.blood" {
                continue;
            }
            // A pin the lock does not have yet is the next one to be installed.
            let (targets, complete) = manifest_targets(&file);
            for target in &targets {
                let target = target_map(target);
                if !contents.has(&target) {
                    contents.add(target, None);
                }
            }
            if !complete && !covered.iter().any(|dir| Path::new(path).starts_with(dir)) {
                contents.unread(path);
            }
        }
        contents
    }

    /// Whether a package is already listed at the version `target` pins.
    fn has(&self, target: &Map<String, Value>) -> bool {
        let Some((repo, folder, kind, pin)) = source_address(target) else {
            return false;
        };
        self.outside.values().any(|known| {
            source_address(&known.target).is_some_and(|(r, f, k, p)| {
                (&r, &f) == (&repo, &folder)
                    && ((k, p) == (kind, pin)
                        || kind == "rev"
                            && known.commit.as_deref().is_some_and(|c| same_commit(c, pin)))
            })
        })
    }

    fn unread(&mut self, path: &str) {
        self.warnings.push(warning(
            "manifest_parse_warning",
            "Guard could not read every Blood package in this file.",
            Some(path),
        ));
    }

    fn add_locked(&mut self, entry: &LockEntry) {
        // An entry without an address is a folder of the project itself.
        let Some(url) = entry.url.as_deref() else {
            return;
        };
        let known = github_url(url);
        if known.as_deref() == Some(OFFICIAL) {
            self.versions.extend(
                entry
                    .reference
                    .as_deref()
                    .and_then(|value| value.strip_prefix("refs/tags/"))
                    .and_then(compiler_version),
            );
            return;
        }
        let target = locked_target(entry, known.as_deref().unwrap_or(url));
        self.add(target_map(&target), entry.commit.clone());
    }

    fn add(&mut self, target: Map<String, Value>, commit: Option<String>) {
        if target
            .get("source_url")
            .and_then(Value::as_str)
            .and_then(github_url)
            .as_deref()
            == Some(OFFICIAL)
        {
            return;
        }
        // A tag that was moved gives two entries that differ in the commit only.
        let key = format!(
            "{}\0{}",
            target
                .get("raw_spec")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            commit.as_deref().unwrap_or_default()
        );
        self.outside
            .entry(key)
            .or_insert(Outside { target, commit });
    }
}
