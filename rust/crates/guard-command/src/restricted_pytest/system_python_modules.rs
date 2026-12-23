//! Compiled modules a sealed system Python loads from outside its own image.
//!
//! The box mounts everything `noexec` and re-admits only inspected images. A
//! `/usr/bin` interpreter has no runtime root of its own, so without these
//! folders `import _decimal` fails to map. Nothing here reads the workspace:
//! the version comes from the resolved binary's own name. A venv's
//! `pyvenv.cfg` only decides whether the distribution's packages, a folder
//! that passes the same ownership rule, are included.

use serde_json::{json, Value};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

const MAX_ENTRIES: usize = 20_000;
const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// Extends a `runtime_roots` reply for the approved executables it answered.
pub(super) fn add(reply: &mut Value, input: &Value, deadline: Instant) {
    let Some(roots) = reply.get_mut("value").and_then(Value::as_array_mut) else {
        return;
    };
    let executables: Vec<PathBuf> = input
        .get("allowed_executables")
        .and_then(|value| serde_json::from_value(value.clone()).ok())
        .unwrap_or_default();
    let system_packages = sees_system_packages(&executables);
    for executable in &executables {
        let Ok(real) = executable.canonicalize() else {
            continue;
        };
        for root in roots_under(&real, Path::new("/"), 0, system_packages, deadline) {
            let root = json!(root);
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
    }
}

/// True without a venv, or when a venv asks for the system's packages. A
/// default venv cannot import them, so inspecting them would only cost time.
fn sees_system_packages(executables: &[PathBuf]) -> bool {
    let mut configs = executables
        .iter()
        .filter_map(|executable| Some(executable.parent()?.parent()?.join("pyvenv.cfg")))
        .filter(|config| std::fs::symlink_metadata(config).is_ok())
        .peekable();
    configs.peek().is_none() || configs.any(|config| asks_for_system_packages(&config))
}

fn asks_for_system_packages(config: &Path) -> bool {
    std::fs::symlink_metadata(config)
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() <= MAX_CONFIG_BYTES)
        && crate::pretool::regular_file::read_regular_to_string(config).is_ok_and(|text| {
            text.lines().any(|line| {
                line.split_once('=').is_some_and(|(key, value)| {
                    key.trim()
                        .eq_ignore_ascii_case("include-system-site-packages")
                        && value.trim().eq_ignore_ascii_case("true")
                })
            })
        })
}

fn roots_under(
    real: &Path,
    system: &Path,
    owner: u32,
    system_packages: bool,
    deadline: Instant,
) -> Vec<PathBuf> {
    let sealed = ["usr/bin", "bin"]
        .iter()
        .any(|folder| real.parent() == Some(system.join(folder).as_path()));
    let Some(version) = real
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("python"))
    else {
        return Vec::new();
    };
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    if !sealed
        || !version
            .split_once('.')
            .is_some_and(|(major, minor)| major == "3" && digits(minor))
    {
        return Vec::new();
    }
    let library = format!("python{version}");
    [
        format!("usr/lib/{library}/lib-dynload"),
        format!("usr/lib64/{library}/lib-dynload"),
        // Where the distribution's own packages live, compiled ones included.
        "usr/lib/python3/dist-packages".to_string(),
    ]
    .iter()
    .filter(|folder| system_packages || !folder.ends_with("dist-packages"))
    .map(|folder| system.join(folder))
    .filter(|folder| only_owner_can_change(folder, system, owner, deadline))
    .collect()
}

/// `folder` and every folder up to `top` are real folders, and they and every
/// entry below belong to `owner` with no group or other write. One entry that
/// fails refuses the whole folder, and so does running out of time.
fn only_owner_can_change(folder: &Path, top: &Path, owner: u32, deadline: Instant) -> bool {
    let sealed = |metadata: &std::fs::Metadata| {
        // A link's own mode bits mean nothing; its owner and folder decide.
        metadata.uid() == owner && (metadata.is_symlink() || metadata.mode() & 0o022 == 0)
    };
    for ancestor in folder.ancestors() {
        if !std::fs::symlink_metadata(ancestor)
            .is_ok_and(|metadata| metadata.is_dir() && sealed(&metadata))
        {
            return false;
        }
        if ancestor == top {
            break;
        }
    }
    let mut pending = vec![folder.to_path_buf()];
    let mut seen = 0;
    while let Some(current) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            return false;
        };
        for entry in entries {
            seen += 1;
            // `DirEntry::metadata` does not follow links.
            let Ok((path, metadata)) =
                entry.and_then(|entry| entry.metadata().map(|metadata| (entry.path(), metadata)))
            else {
                return false;
            };
            if seen > MAX_ENTRIES || Instant::now() >= deadline || !sealed(&metadata) {
                return false;
            }
            if metadata.is_dir() {
                pending.push(path);
            }
        }
    }
    true
}

#[cfg(test)]
#[path = "system_python_modules_tests.rs"]
mod tests;
