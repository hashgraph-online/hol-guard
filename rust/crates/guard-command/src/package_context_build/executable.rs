//! Package-manager executable identity (`executable_material`).

use std::collections::BTreeMap;
#[cfg(unix)]
use std::collections::BTreeSet;

use crate::launch_identity_common::sha256_hex;
use serde_json::Value;

use crate::codex_output_py::PyPath;
use crate::hook_adapter_value::OValue;

#[cfg(unix)]
use super::fs::ResolveError;
use super::fs::{ContextFiles, Fs, MAX_EXECUTABLE_BYTES};
use super::ports::Ports;
use super::windows_paths::model;
use super::{object, path_name, text, BuildError, Built};

const LAUNCH_UNAVAILABLE: &str = "package_manager_launch_identity_unavailable";
const EXECUTABLE_UNAVAILABLE: &str = "package_manager_executable_unavailable";

pub(super) struct ExecutableInput<'a> {
    pub(super) workspace: &'a str,
    pub(super) repository_root: Option<&'a str>,
    pub(super) manager: &'a str,
    pub(super) executable: Option<&'a str>,
    pub(super) arguments: &'a [String],
    pub(super) environment: &'a BTreeMap<String, String>,
    pub(super) fallback_path: Option<&'a str>,
}

impl ExecutableInput<'_> {
    /// The PATH a bare name is searched in, empty when none is known.
    fn search_path(&self) -> &str {
        self.environment
            .get("PATH")
            .map(String::as_str)
            .or(self.fallback_path)
            .unwrap_or_default()
    }
}

/// `os.access(path, X_OK)` plus `exists` and not-a-directory (`shutil._access_check`).
#[cfg(unix)]
fn executable_file(fs: &Fs, path: &str) -> Built<bool> {
    // `os.path.exists` and `os.path.isdir` swallow every OSError, so an
    // untraversable PATH entry is skipped instead of failing the build.
    if !matches!(fs.exists(path), Ok(true)) || matches!(fs.is_dir(path), Ok(true) | Err(_)) {
        return Ok(false);
    }
    Ok(nix::unistd::access(&fs.fs_path(path), nix::unistd::AccessFlags::X_OK).is_ok())
}

/// `shutil.which(name, path=...)` for a bare command name.
#[cfg(unix)]
fn which(fs: &Fs, name: &str, search_path: &str) -> Built<Option<String>> {
    if search_path.is_empty() {
        return Ok(None);
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for directory in search_path.split(':') {
        if !seen.insert(directory) {
            continue;
        }
        let candidate = if directory.is_empty() {
            name.to_owned()
        } else if directory.ends_with('/') {
            format!("{directory}{name}")
        } else {
            format!("{directory}/{name}")
        };
        if executable_file(fs, &candidate)? {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

#[cfg(unix)]
fn resolve_strict(fs: &Fs, path: &str) -> Built<Option<String>> {
    match fs.resolve(path, true) {
        Ok(resolved) => Ok(Some(resolved)),
        Err(ResolveError::Os) => Ok(None),
        Err(other) => Err(other.into_fatal(path)),
    }
}

#[cfg(windows)]
fn locate(fs: &Fs, input: &ExecutableInput<'_>, requested: &str) -> Built<Option<String>> {
    super::executable_windows::locate(fs, input.workspace, requested, input.search_path())
}

#[cfg(unix)]
fn locate(fs: &Fs, input: &ExecutableInput<'_>, requested: &str) -> Built<Option<String>> {
    if requested.contains('/') || requested.contains('\\') {
        let expanded = fs.expanduser(requested)?;
        let candidate = if expanded.starts_with('/') {
            expanded
        } else {
            PyPath::new(input.workspace).join(&expanded).to_string()
        };
        return resolve_strict(fs, &candidate);
    }
    let search = input
        .environment
        .get("PATH")
        .map(String::as_str)
        .or(input.fallback_path);
    let Some(search) = search else {
        return Ok(None);
    };
    match which(fs, requested, search)? {
        Some(found) => fs
            .resolve(&found, false)
            .map(Some)
            .map_err(|error| error.into_fatal(&found)),
        None => Ok(None),
    }
}

/// `_canonical_executable_location`.
fn canonical_location(candidate: &str, workspace: &str, repository_root: Option<&str>) -> String {
    let path = PyPath::new(candidate);
    for (label, root) in [
        ("workspace", Some(workspace)),
        ("repository", repository_root),
    ] {
        let Some(root) = root else { continue };
        if let Some(parts) = path.relative_to(&PyPath::new(root)) {
            let relative = if parts.is_empty() {
                ".".to_owned()
            } else {
                parts.join("/")
            };
            return format!("{label}:{relative}");
        }
    }
    format!("external:{candidate}")
}

/// `_portable_launch_identity`.
fn portable_identity(
    value: &Value,
    workspace: &str,
    repository_root: Option<&str>,
) -> Built<OValue> {
    Ok(match value {
        Value::Object(map) => {
            let mut normalized = crate::hook_adapter_value::OMap::new();
            for (key, item) in map {
                // An `env` shebang records the PATH it searched. The resolved
                // interpreter's path and digest already pin the result, so the
                // raw PATH digest is left out, as in `executable_material`.
                if key == "search_path_sha256" {
                    continue;
                }
                // Inode numbers, device ids and the two timestamps say where a
                // file sits on this host and when it was last written, not what
                // it will run. `sha256`, `size`, `mode` and the resolved path
                // already pin that. Keeping them would retire a saved package
                // approval every time a reinstall, a corepack refresh or any
                // other atomic rewrite put the same bytes back under a new
                // inode, which is what made package approvals look unsaveable.
                if matches!(
                    key.as_str(),
                    "change_time_ns" | "device" | "inode" | "modified_time_ns"
                ) {
                    continue;
                }
                #[cfg(windows)]
                if super::executable_windows::volatile_field(key) {
                    continue;
                }
                let tracked = matches!(key.as_str(), "path" | "launch_cwd" | "command");
                if let (true, Value::String(raw)) = (tracked, item) {
                    let replacement = match model(raw) {
                        Some(path) if PyPath::new(&path).is_absolute() => {
                            canonical_location(&path, workspace, repository_root)
                        }
                        _ => raw.clone(),
                    };
                    normalized.insert(key, OValue::Str(replacement));
                    continue;
                }
                normalized.insert(key, portable_identity(item, workspace, repository_root)?);
            }
            OValue::Map(normalized)
        }
        Value::Array(items) => OValue::List(
            items
                .iter()
                .map(|item| portable_identity(item, workspace, repository_root))
                .collect::<Built<Vec<_>>>()?,
        ),
        other => OValue::from_wire(other).map_err(|reason| {
            BuildError::Fatal(format!("unrepresentable launch identity value: {reason}"))
        })?,
    })
}

fn requested_name(requested: &str) -> String {
    path_name(&model(requested).unwrap_or_else(|| requested.to_owned()))
}

fn unavailable(manager: &str, requested: &str, status: &str) -> OValue {
    object(vec![
        ("manager", text(manager)),
        ("requested", text(&requested_name(requested))),
        ("status", text(status)),
    ])
}

pub(super) fn executable_material(
    fs: &Fs,
    files: &mut ContextFiles,
    ports: &mut dyn Ports,
    input: &ExecutableInput<'_>,
) -> Built<(OValue, Option<&'static str>)> {
    let manager = input.manager;
    let requested = match input.executable {
        Some(value) if !value.is_empty() => value,
        _ => manager,
    };
    if requested.is_empty()
        || requested == "unknown"
        || [";", "&&", "||", "|"]
            .iter()
            .any(|token| requested.contains(token))
    {
        return Ok((
            object(vec![
                ("manager", text(manager)),
                ("status", text("unavailable")),
            ]),
            Some(EXECUTABLE_UNAVAILABLE),
        ));
    }
    let Some(candidate) = locate(fs, input, requested)? else {
        return Ok((
            unavailable(manager, requested, "unavailable"),
            Some(EXECUTABLE_UNAVAILABLE),
        ));
    };
    let payload = match files.read(fs, &candidate, MAX_EXECUTABLE_BYTES, true) {
        Ok(payload) => payload,
        Err(BuildError::Unavailable(reason)) => {
            return Ok((unavailable(manager, requested, reason), Some(reason)));
        }
        Err(fatal) => return Err(fatal),
    };
    let location = canonical_location(&candidate, input.workspace, input.repository_root);
    // Windows names the searched PATH explicitly: without one the identity
    // would fall back to this process's own.
    let search_path = if cfg!(windows) {
        Some(input.search_path())
    } else {
        input.environment.get("PATH").map(String::as_str)
    };
    // Reporting-only options are dropped before the argv is digested. `-q`
    // changes nothing about which bytes the manager installs, so an approval
    // saved for the quiet spelling has to cover the loud one and the other way
    // round. Only the binding sees the stripped form; the review card still
    // carries the command exactly as it was typed.
    let bound_arguments = crate::package_manager_command::strip_manager_presentation_arguments(
        manager,
        input.arguments,
    );
    let identity = ports.launch_identity(
        requested,
        &bound_arguments,
        search_path,
        input.workspace,
        input.environment,
    );
    let content_digest = sha256_hex(&payload);
    let verified = identity.get("executable").is_some_and(|executable| {
        executable.is_object()
            && executable.get("status").and_then(Value::as_str) == Some("verified")
            && executable.get("sha256").and_then(Value::as_str) == Some(content_digest.as_str())
    });
    if !verified {
        let mut material = unavailable(manager, requested, LAUNCH_UNAVAILABLE);
        // The file was read, so a change to it still changes the context.
        if let (true, OValue::Map(map)) = (cfg!(windows), &mut material) {
            map.insert("content_digest", text(&content_digest));
            map.insert("location", text(&location));
        }
        return Ok((material, Some(LAUNCH_UNAVAILABLE)));
    }
    // PATH itself is not bound. `location` and `content_digest` already pin the
    // binary a bare name resolved to, so a different executable earlier in PATH
    // still changes this material, while an unrelated directory added to PATH
    // (agent shims, version managers) leaves a saved approval valid.
    let mut material = vec![
        ("content_digest", text(&content_digest)),
        (
            "launch_identity",
            portable_identity(&identity, input.workspace, input.repository_root)?,
        ),
        ("location", text(&location)),
        ("manager", text(manager)),
        ("requested", text(&requested_name(requested))),
    ];
    if !ports.launch_identity_reusable(&identity) {
        material.push(("status", text(LAUNCH_UNAVAILABLE)));
        return Ok((object(material), Some(LAUNCH_UNAVAILABLE)));
    }
    Ok((object(material), None))
}
