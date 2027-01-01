//! Fingerprint one verified release locally. Only group names enter the public receipt.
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
struct Input {
    schema: String,
    snapshot: String,
    digest: String,
    packages: Vec<(String, Vec<String>)>,
}

#[derive(Default)]
struct Groups(BTreeMap<&'static str, BTreeSet<[u8; 32]>>);

// Look only at root mapping keys. Streaming decodes YAML escapes without expanding
// aliases or constructing values from a header the guarded loader declined.
fn has_tool_key(header: &str) -> bool {
    use saphyr_parser::{Event, Parser};
    let mut depth = 0usize;
    let mut key = true;
    for next in Parser::new_from_str(header).take(crate::hermes_yaml::MAX_NODES) {
        let Ok((event, _)) = next else { break };
        match event {
            Event::MappingStart(..) | Event::SequenceStart(..) => {
                if depth == 1 {
                    key = !key;
                }
                depth += 1;
                if depth > crate::hermes_yaml::MAX_DEPTH {
                    break;
                }
            }
            Event::MappingEnd | Event::SequenceEnd => depth = depth.saturating_sub(1),
            Event::Scalar(ref value, ..) if depth == 1 && key && value == "allowed-tools" => {
                return true;
            }
            Event::Scalar(..) | Event::Alias(_) if depth == 1 => key = !key,
            _ => {}
        }
    }
    false
}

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

    // Keep each field bound to its parent, including the server that owns a tool.
    fn manifest(&mut self, path: &str, value: &Value, owner: [u8; 32], server_map: bool) {
        match value {
            Value::Object(entries) => {
                for (key, child) in entries {
                    let id: [u8; 32] = Sha256::new()
                        .chain_update(owner)
                        .chain_update(b"k")
                        .chain_update(key)
                        .finalize()
                        .into();
                    if server_map {
                        self.manifest(path, child, id, false);
                        continue;
                    }
                    let group = match key.as_str() {
                        "tools" | "tool" | "tool_names" | "toolNames" | "allowed-tools" => "tools",
                        "oauthScopes" | "oauth_scopes" | "scopes" | "permissions"
                        | "account_scopes" => "scopes",
                        "url" | "urls" | "httpUrl" | "endpoint" | "endpoints" | "remotes" => {
                            "endpoints"
                        }
                        "command" | "commands" | "entrypoint" | "args" | "bin" => "commands",
                        "hooks" | "hook" => "hooks",
                        _ => {
                            let servers = matches!(key.as_str(), "mcpServers" | "servers")
                                && child.is_object();
                            self.manifest(path, child, id, servers);
                            continue;
                        }
                    };
                    self.add(group, path, &hex::encode(id), &child.to_string());
                }
            }
            Value::Array(items) => {
                for (index, child) in items.iter().enumerate() {
                    let id = Sha256::new()
                        .chain_update(owner)
                        .chain_update(b"i")
                        .chain_update((index as u64).to_be_bytes())
                        .finalize();
                    self.manifest(path, child, id.into(), false);
                }
            }
            _ => {}
        }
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
                        "scripts" | "gypfile" => "scripts",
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
                    "/build-system/build-backend",
                    "/build-system/backend-path",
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
            | "requirements.lock"
            | "uv.lock"
            | "poetry.lock"
            | "Pipfile.lock"
            | "Cargo.lock"
            | "go.sum" => self.add("lockfiles", path, "", body),
            "binding.gyp" => self.add("scripts", path, "", body),
            "hooks.json" => self.add("hooks", path, "", body),
            _ if name.ends_with(".json") && path.split('/').any(|part| part == "hooks") => {
                self.add("hooks", path, "", body)
            }
            _ if name.ends_with(".json") => {
                let doc: Value = serde_json::from_str(body).ok()?;
                self.manifest(path, &doc, [0; 32], false);
            }
            "SKILL.md" => {
                // The aggregate tool set can stay the same when two skills swap permissions.
                // Bind the entire YAML value (including folded scalars) to its own skill.
                let mut lines = body.lines();
                if lines.next()?.trim_end_matches([' ', '\t']) != "---" {
                    return None;
                }
                let mut header = String::new();
                loop {
                    let line = lines.next()?;
                    if line.trim_end_matches([' ', '\t']) == "---" {
                        break;
                    }
                    header.push_str(line);
                    header.push('\n');
                }
                let Ok(Some(entries)) = crate::hermes_inspect::parse_yaml_mapping(&header) else {
                    // An alias can refer anywhere in the header. Keep the bounded parser's
                    // refusal and bind just the header to this skill, never its prose.
                    let group = if has_tool_key(&header) {
                        "tools"
                    } else {
                        "other"
                    };
                    self.add(group, path, "unparsed-header", &header);
                    return Some(());
                };
                for (key, value) in entries {
                    if key == "allowed-tools" {
                        self.add("tools", path, &key, &value.canonical_key());
                    }
                }
            }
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
        let body = parts.next()?;
        let (path, executable, binary) = crate::scanner_release_binding::frame(path);
        if executable {
            groups.add("scripts", path, "mode", "100755");
        }
        if binary {
            groups.add("other", path, "binary", body);
            continue;
        }
        if groups.file(path, body).is_none() {
            // Unparsed fixtures only matter if their bytes changed.
            groups.add("other", path, "unparsed", body);
        }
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
                "hooks" | "portable_hook_execution" | "portable_hook_input" => "hooks",
                "capability" if label.starts_with("capability:portable_hook_") => "hooks",
                "commands" | "subprocesses" | "launch_package" | "launch_registry" => "commands",
                // The binding hashes both command and URL targets. Use typed manifest fields instead.
                "launch_target" => continue,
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
    let input: Input = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if input.schema != SCHEMA {
        return Err(INVALID.into());
    }
    let digest = input.digest.clone();
    let groups = collect(input).ok_or(INVALID)?;
    let mut hashes = BTreeMap::new();
    for (name, values) in groups.0 {
        let mut hash = Sha256::new();
        for value in values {
            hash.update(value);
        }
        hashes.insert(name, hex::encode(hash.finalize()));
    }
    Ok(json!({"schema":SCHEMA, "digest":digest, "groups":hashes}))
}
