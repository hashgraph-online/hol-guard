//! What a session's package decisions are read from (GSB-T180).
//!
//! The resident reads these on the host when a session starts, before any
//! contained run of it, with the same no-follow, size-capped reads as pin
//! discovery:
//!
//! - Lockfile pins from the workspace root: `package-lock.json`, `bun.lock`
//!   and `uv.lock`. An entry pins a name and version to the integrity the
//!   lockfile records. An entry with no integrity pins nothing.
//! - The verdict cache, `package-verdicts-v1.json` in the Guard home, which
//!   the resident refreshes from the intelligence feed and the person's
//!   approvals.
//!
//! A malformed file contributes nothing, so the fetches it would have
//! pinned are held, never passed.

use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

use crate::discover::read_within;
use crate::registry_verdict::{
    npm_artifact, python_artifact, python_hash, python_name, python_version, Artifact, Ecosystem,
    Packages, Verdict,
};

/// The verdict cache's file in the Guard home.
pub const VERDICTS_FILE: &str = "package-verdicts-v1.json";
const VERDICTS_SCHEMA: &str = "guard.package-verdicts.v1";
/// Lockfiles of large projects run to several megabytes.
const MAX_LOCKFILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_VERDICT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Deserialize)]
struct Cache {
    schema: String,
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    ecosystem: Ecosystem,
    name: String,
    version: String,
    #[serde(flatten)]
    verdict: Verdict,
}

/// Load a session's package knowledge from its workspace and Guard home.
pub fn load(workspace: &Path, guard_home: &Path, packages: &mut Packages) {
    if let Some(text) = read_within(&workspace.join("package-lock.json"), MAX_LOCKFILE_BYTES) {
        npm_lock(&text, packages);
    }
    if let Some(text) = read_within(&workspace.join("bun.lock"), MAX_LOCKFILE_BYTES) {
        bun_lock(&text, packages);
    }
    if let Some(text) = read_within(&workspace.join("uv.lock"), MAX_LOCKFILE_BYTES) {
        uv_lock(&text, packages);
    }
    if let Some(text) = read_within(&guard_home.join(VERDICTS_FILE), MAX_VERDICT_BYTES) {
        verdicts(&text, packages);
    }
}

/// `package-lock.json` version 2 or 3: each `packages` entry under a
/// `node_modules/` key, with its `version` and `integrity`.
pub fn npm_lock(text: &str, packages: &mut Packages) {
    let Ok(lock) = serde_json::from_str::<Value>(text) else {
        return;
    };
    let Some(entries) = lock.get("packages").and_then(Value::as_object) else {
        return;
    };
    for (key, entry) in entries {
        let Some(name) = key
            .rsplit("node_modules/")
            .next()
            .filter(|_| key.contains("node_modules/"))
        else {
            continue;
        };
        let field = |name: &str| entry.get(name).and_then(Value::as_str);
        // An aliased install (`"alias": "npm:real@1.0.0"`) sits under the
        // alias's path but is fetched by its real name, which the entry's
        // `name` carries.
        let name = field("name").unwrap_or(name);
        if let (Some(version), Some(integrity)) = (field("version"), field("integrity")) {
            npm_pin(name, version, integrity, packages);
        }
    }
}

/// `bun.lock`: one line per package, an array whose first string is
/// `name@version` and whose last string is the integrity.
pub fn bun_lock(text: &str, packages: &mut Packages) {
    for line in text.lines() {
        let Some((_, array)) = line.split_once(": [\"") else {
            continue;
        };
        let Some((spec, _)) = array.split_once('"') else {
            continue;
        };
        let Some(integrity) = array
            .trim_end()
            .strip_suffix("\"],")
            .and_then(|rest| rest.rsplit('"').next())
        else {
            continue;
        };
        if let Some((name, version)) = spec.rsplit_once('@').filter(|(name, _)| !name.is_empty()) {
            npm_pin(name, version, integrity, packages);
        }
    }
}

fn npm_pin(name: &str, version: &str, integrity: &str, packages: &mut Packages) {
    if !integrity.starts_with("sha512-") {
        return;
    }
    let base = name.rsplit('/').next().unwrap_or(name);
    // The path the registry serves the artifact at names it, so a pin is
    // only kept when that path parses back to the same name and version.
    if let Some(artifact) = npm_artifact(&format!("/{name}/-/{base}-{version}.tgz")) {
        if artifact.name == name.to_ascii_lowercase() && artifact.version == version {
            packages.pin(artifact, integrity.to_owned());
        }
    }
}

/// `uv.lock`: every `url = "…", hash = "sha256:…"` pair of a source
/// archive or wheel.
pub fn uv_lock(text: &str, packages: &mut Packages) {
    for line in text.lines() {
        let (Some(url), Some(hash)) = (
            quoted_after(line, "url = \""),
            quoted_after(line, "hash = \""),
        ) else {
            continue;
        };
        let Ok(url) = url::Url::parse(url) else {
            continue;
        };
        if let (Some(artifact), Some(integrity)) = (python_artifact(url.path()), python_hash(hash))
        {
            packages.pin(artifact, integrity);
        }
    }
}

fn quoted_after<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    let rest = &line[line.find(marker)? + marker.len()..];
    Some(&rest[..rest.find('"')?])
}

/// The verdict cache. Names and versions are compared the way each index
/// compares them.
pub fn verdicts(text: &str, packages: &mut Packages) {
    let Ok(cache) = serde_json::from_str::<Cache>(text) else {
        return;
    };
    if cache.schema != VERDICTS_SCHEMA {
        return;
    }
    for entry in cache.entries {
        let (name, version) = match entry.ecosystem {
            Ecosystem::Npm => (entry.name.to_ascii_lowercase(), entry.version),
            Ecosystem::PyPi => (
                python_name(&entry.name),
                python_version(&entry.version).unwrap_or(entry.version),
            ),
        };
        let artifact = Artifact {
            ecosystem: entry.ecosystem,
            name,
            version,
        };
        packages.verdict(artifact, entry.verdict);
    }
}

#[cfg(test)]
#[path = "registry_pins_tests.rs"]
mod tests;
