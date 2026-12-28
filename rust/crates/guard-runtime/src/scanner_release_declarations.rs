//! Compare verified release inputs locally. Only fixed group names leave this projection.
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const FEATURE: &str = "native-scanner-release-declarations-v1";
pub(crate) const COMMAND: &str = "scanner-release-declarations";
const SCHEMA: &str = "guard.release-declarations.v1";
const INVALID: &str = "invalid release declarations";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    schema: String,
    previous: Input,
    current: Input,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    snapshot: String,
    digest: String,
    packages: Vec<(String, Vec<String>)>,
}

#[derive(Default)]
struct Groups(BTreeMap<&'static str, BTreeSet<[u8; 32]>>);

impl Groups {
    fn add(&mut self, group: &'static str, path: &str, key: &str, body: &str) {
        let mut hash = Sha256::new();
        for field in [path, key, body] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field);
        }
        self.0
            .entry(group)
            .or_default()
            .insert(hash.finalize().into());
    }

    fn file(&mut self, path: &str, body: &str) -> Option<()> {
        let name = path.rsplit('/').next()?;
        match name {
            "package.json" => {
                let manifest: Value = serde_json::from_str(body).ok()?;
                for (key, value) in manifest.as_object()? {
                    let group = match key.as_str() {
                        "dependencies"
                        | "devDependencies"
                        | "peerDependencies"
                        | "optionalDependencies"
                        | "bundledDependencies"
                        | "bundleDependencies"
                        | "overrides"
                        | "resolutions" => "dependencies",
                        "scripts" => "scripts",
                        "bin" | "main" => "commands",
                        _ => continue,
                    };
                    self.add(group, path, key, &value.to_string());
                }
            }
            "pyproject.toml" => {
                let manifest: toml::Table = toml::from_str(body).ok()?;
                let doc = serde_json::to_value(manifest).ok()?;
                for key in [
                    "/project/dependencies",
                    "/project/optional-dependencies",
                    "/build-system/requires",
                    "/dependency-groups",
                    "/tool/poetry/dependencies",
                    "/tool/poetry/group",
                ] {
                    if let Some(value) = doc.pointer(key) {
                        self.add("dependencies", path, key, &value.to_string());
                    }
                }
                for key in [
                    "/project/scripts",
                    "/project/gui-scripts",
                    "/tool/poetry/scripts",
                ] {
                    if let Some(value) = doc.pointer(key) {
                        self.add("scripts", path, key, &value.to_string());
                    }
                }
            }
            "package-lock.json"
            | "npm-shrinkwrap.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "bun.lock"
            | "uv.lock"
            | "poetry.lock"
            | "Pipfile.lock"
            | "Cargo.lock"
            | "go.sum" => self.add("lockfiles", path, "", body),
            "hooks.json" => self.add("hooks", path, "", body),
            "requirements.txt" | "requirements.in" => self.add("dependencies", path, "", body),
            _ if matches!(
                name.rsplit_once('.').map(|(_, ext)| ext),
                Some(
                    "js" | "ts"
                        | "mjs"
                        | "cjs"
                        | "mts"
                        | "cts"
                        | "py"
                        | "sh"
                        | "bash"
                        | "ps1"
                        | "rb"
                )
            ) || body.starts_with("#!") =>
            {
                self.add("scripts", path, "", body)
            }
            _ => {}
        }
        Some(())
    }
}

fn collect(input: Input) -> Option<Groups> {
    if hex::encode(Sha256::digest(input.snapshot.as_bytes())) != input.digest
        || input.packages.is_empty()
    {
        return None;
    }
    let mut groups = Groups::default();
    let mut parts = input.snapshot.strip_suffix('\0')?.split('\0');
    while let Some(path) = parts.next() {
        groups.file(path, parts.next()?)?;
    }
    for (package, labels) in input.packages {
        // The scanner caps each package at 512 labels. Never infer equality at that limit.
        if labels.len() >= 512 {
            return None;
        }
        for label in labels {
            let group = match label.split_once(':')?.0 {
                "tools" => "tools",
                "account_scopes" => "scopes",
                "network_destinations" => "endpoints",
                "hooks" | "portable_hook" => "hooks",
                "commands" | "subprocesses" | "launch_target" | "launch_registry" => "commands",
                "file_paths" => continue,
                _ => "other",
            };
            groups.add(group, &package, "", &label);
        }
    }
    Some(groups)
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > crate::MAX_NATIVE_REQUEST_BYTES {
        return Err(INVALID.into());
    }
    let pair: Pair = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if pair.schema != SCHEMA {
        return Err(INVALID.into());
    }
    let old = collect(pair.previous).ok_or(INVALID)?;
    let new = collect(pair.current).ok_or(INVALID)?;
    let changed: BTreeSet<_> = old
        .0
        .keys()
        .chain(new.0.keys())
        .filter(|key| old.0.get(*key) != new.0.get(*key))
        .collect();
    let status = if changed.is_empty() {
        "none_detected"
    } else {
        "changes_detected"
    };
    Ok(json!({"schema":SCHEMA, "status":status, "changedGroups":changed}))
}
