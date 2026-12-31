//! What the files of a Blood project say about its packages.
use super::{LOCK, MANIFESTS};
use crate::blood_free_list::{compiler_version, same_commit};
use crate::blood_releases::source_address;
use crate::package_intent_common::{resolve_path_within_workspace, PackageIntentTarget};
use crate::package_intent_parser::blood::{
    is_lock, lock_entries, locked_target, manifest_targets, quote_value, without_comments,
    LockEntry, MAX_LOCK_BYTES,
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

/// Whether a `package.lock` is Blood's, told from how it starts so that size
/// does not hide it. Blanks and comments may come first. One Guard cannot open,
/// or that holds nothing else, counts beside a Blood project.
fn names_lock(workspace: &Path, relative: &str) -> bool {
    let Some(file) = resolve_path_within_workspace(workspace, relative) else {
        return is_beside_manifest(&workspace.join(relative));
    };
    let mut start = Vec::new();
    let opened = crate::pretool::regular_file::open_regular(&file)
        .and_then(|open| open.take(MAX_LOCK_BYTES).read_to_end(&mut start));
    let text = String::from_utf8_lossy(&start);
    let text = without_comments(&text);
    if opened.is_ok() && !text.trim_start_matches('\u{feff}').trim().is_empty() {
        return is_lock(&text);
    }
    is_beside_manifest(&file)
}

fn is_beside_manifest(file: &Path) -> bool {
    file.symlink_metadata().is_ok()
        && MANIFESTS
            .iter()
            .any(|name| file.with_file_name(name).is_file())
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
    /// The commits a `package.blood` pins for a version listed by its tag.
    pub revisions: BTreeSet<String>,
    /// The folders whose lock file names it.
    locked: BTreeSet<PathBuf>,
    /// The folders whose `package.blood` names it.
    declared: BTreeSet<PathBuf>,
}

impl Outside {
    /// The folders of the projects that use the package. A lock file speaks for
    /// its own folder when no project below it names the package.
    pub fn folders(&self) -> Vec<&Path> {
        let shared = self.locked.iter().filter(|lock| {
            let covered = |dir: &PathBuf| dir.starts_with(lock);
            !self.declared.iter().any(covered)
        });
        self.declared
            .iter()
            .chain(shared)
            .map(PathBuf::as_path)
            .collect()
    }

    pub fn hash(&self) -> Option<String> {
        pinned_hash(&self.target)
    }
}

fn pinned_hash(target: &Map<String, Value>) -> Option<String> {
    let tokens = crate::shell_tokens(target.get("raw_spec")?.as_str()?, false).ok()?;
    let words: Vec<_> = tokens.iter().map(String::as_str).collect();
    crate::blood_index::option(&words, "--hash").map(str::to_owned)
}

fn folder_of(path: &str) -> PathBuf {
    Path::new(path).parent().unwrap_or(Path::new("")).to_owned()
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
            covered.push(folder_of(path));
            for entry in &entries {
                contents.add_locked(entry, folder_of(path));
            }
        }
        for path in manifests
            .iter()
            .filter(|path| MANIFESTS.contains(&file_name(path)))
        {
            contents.present = true;
            let Some(file) = resolve_path_within_workspace(workspace, path) else {
                // A link that is broken or leaves the project.
                if workspace.join(path).symlink_metadata().is_ok() {
                    contents.unread(path);
                }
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
                contents.declare(target_map(target), folder_of(path));
            }
            if !complete && !covered.iter().any(|dir| Path::new(path).starts_with(dir)) {
                contents.unread(path);
            }
        }
        contents
    }

    /// Add a pin of a `package.blood`. A version that is already listed keeps
    /// one entry with its tag, unless the two name different checksums.
    fn declare(&mut self, target: Map<String, Value>, folder: PathBuf) {
        let hash = pinned_hash(&target);
        let same: Vec<String> = self
            .outside
            .iter()
            .filter(|(_, known)| {
                same_version(known, &target)
                    && (hash.is_none() || known.hash().is_none() || known.hash() == hash)
            })
            .map(|(key, _)| key.clone())
            .collect();
        if same.is_empty() {
            if let Some(added) = self.add(target, None) {
                added.declared.insert(folder);
            }
            return;
        }
        for key in same {
            let Some(mut known) = self.outside.remove(&key) else {
                continue;
            };
            known.declared.insert(folder.clone());
            if let (Some((_, _, "rev", pin)), Some((_, _, "tag", _))) =
                (source_address(&target), source_address(&known.target))
            {
                known.revisions.insert(pin.to_owned());
            }
            let Some(hash) = hash.as_deref().filter(|_| known.hash().is_none()) else {
                self.outside.insert(key, known);
                continue;
            };
            if let Some(Value::String(spec)) = known.target.get_mut("raw_spec") {
                spec.push_str(&format!(" --hash {}", quote_value(hash)));
            }
            if let Some(added) = self.add(known.target, known.commit) {
                added.declared.append(&mut known.declared);
                added.locked.append(&mut known.locked);
                added.revisions.append(&mut known.revisions);
            }
        }
    }

    fn unread(&mut self, path: &str) {
        self.warnings.push(warning(
            "manifest_parse_warning",
            "Guard could not read every Blood package in this file.",
            Some(path),
        ));
    }

    fn add_locked(&mut self, entry: &LockEntry, folder: PathBuf) {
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
        if let Some(added) = self.add(target_map(&target), entry.commit.clone()) {
            added.locked.insert(folder);
        }
    }

    fn add(&mut self, target: Map<String, Value>, commit: Option<String>) -> Option<&mut Outside> {
        if target
            .get("source_url")
            .and_then(Value::as_str)
            .and_then(github_url)
            .as_deref()
            == Some(OFFICIAL)
        {
            return None;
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
        Some(self.outside.entry(key).or_insert(Outside {
            target,
            commit,
            revisions: BTreeSet::new(),
            locked: BTreeSet::new(),
            declared: BTreeSet::new(),
        }))
    }
}

/// Whether a listed package is the version `target` pins.
fn same_version(known: &Outside, target: &Map<String, Value>) -> bool {
    let (Some((repo, folder, kind, pin)), Some((r, f, k, p))) =
        (source_address(target), source_address(&known.target))
    else {
        return false;
    };
    (r, f) == (repo, folder)
        && ((k, p) == (kind, pin)
            || kind == "rev" && known.commit.as_deref().is_some_and(|c| same_commit(c, pin)))
}
