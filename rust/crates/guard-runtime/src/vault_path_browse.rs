//! Fast 1-level local directory and `.env*` file browser for Vault.
//!
//! Never recurses into subdirectories (no `node_modules` / `.git` freeze),
//! never exposes non-`.env` filenames, and always surfaces hidden dotfiles
//! regardless of OS file-picker defaults.

use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{json, Value};

use crate::vault_env_parse::is_valid_vault_segment;

pub(crate) const PATH_BROWSE: &str = "/v1/vault/browse-env";

const MAX_BROWSE_DIRS: usize = 200;
const MAX_BROWSE_ENV_FILES: usize = 100;
const SKIP_BROWSE_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".next",
    "__pycache__",
    ".venv",
    ".Trash",
];

#[derive(Deserialize)]
struct BrowseRequest {
    #[serde(default)]
    path: String,
}

pub(crate) fn env_basename(name: &str) -> bool {
    name == ".env" || name.starts_with(".env.")
}

pub(crate) fn canonical_env_target_allowed(path: &Path) -> bool {
    let Ok(canonical) = fs::canonicalize(path) else {
        return false;
    };
    let Ok(meta) = fs::metadata(&canonical) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Some(name) = canonical.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    env_basename(name) || name.ends_with(".env")
}

pub(crate) fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
}

pub(crate) fn expand_home(input: &str) -> PathBuf {
    if input == "~" {
        if let Some(home) = user_home_dir() {
            return home;
        }
    }
    if let Some(rest) = input
        .strip_prefix("~/")
        .or_else(|| input.strip_prefix("~\\"))
    {
        if let Some(home) = user_home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(input)
}

pub(crate) fn suggest_scope_for_dir(dir: &Path) -> String {
    let Some(raw) = dir.file_name().and_then(|n| n.to_str()) else {
        return "default".to_owned();
    };
    let sanitized: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .take(63)
        .collect();
    if is_valid_vault_segment(&sanitized, true) {
        sanitized
    } else {
        "default".to_owned()
    }
}

pub(crate) fn list_direct_env_files(dir: &Path) -> Vec<(String, PathBuf, u64)> {
    let mut files = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return files;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !env_basename(&name) {
            continue;
        }
        let path = entry.path();
        if !canonical_env_target_allowed(&path) {
            continue;
        }
        let byte_len = fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
        files.push((name, path, byte_len));
        if files.len() >= MAX_BROWSE_ENV_FILES {
            break;
        }
    }
    files.sort_by(|a, b| {
        let a_exact = a.0 == ".env";
        let b_exact = b.0 == ".env";
        b_exact.cmp(&a_exact).then_with(|| a.0.cmp(&b.0))
    });
    files
}

fn dir_directly_has_env(dir: &Path) -> bool {
    if dir.join(".env").is_file() {
        return true;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.take(64).flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if env_basename(name) && entry.path().is_file() {
                return true;
            }
        }
    }
    false
}

pub(crate) fn browse(body: &[u8]) -> (u16, Value) {
    let request: BrowseRequest = if body.is_empty() {
        BrowseRequest {
            path: String::new(),
        }
    } else {
        match serde_json::from_slice(body) {
            Ok(request) => request,
            Err(_) => {
                return (
                    400,
                    json!({"ok": false, "error": "vault_browse_payload_invalid"}),
                );
            }
        }
    };

    let home = user_home_dir();
    let trimmed = request.path.trim();
    let target = if trimmed.is_empty() {
        match home.clone() {
            Some(dir) => dir,
            None => {
                return (
                    400,
                    json!({"ok": false, "error": "env_path_empty", "detail": "Enter a project folder or .env path."}),
                );
            }
        }
    } else {
        expand_home(trimmed)
    };

    let meta = match fs::metadata(&target) {
        Ok(meta) => meta,
        Err(_) => {
            return (
                404,
                json!({"ok": false, "error": "env_path_not_found", "detail": "No folder or file exists at that path. Check the spelling — paths are case-sensitive."}),
            );
        }
    };
    if !meta.is_dir() {
        return (
            400,
            json!({"ok": false, "error": "env_path_not_a_directory", "detail": "That path points to a file, not a folder."}),
        );
    }

    let current = fs::canonicalize(&target).unwrap_or(target);
    let parent_path = current.parent().map(|p| p.to_string_lossy().into_owned());
    let env_files: Vec<Value> = list_direct_env_files(&current)
        .into_iter()
        .map(|(name, path, byte_len)| {
            json!({
                "name": name,
                "path": path.to_string_lossy(),
                "byte_len": byte_len,
            })
        })
        .collect();

    let mut dirs: Vec<(String, PathBuf, bool)> = Vec::new();
    if let Ok(entries) = fs::read_dir(&current) {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if SKIP_BROWSE_DIRS.contains(&name.as_str()) {
                continue;
            }
            let path = entry.path();
            let is_dir = fs::metadata(&path).map(|m| m.is_dir()).unwrap_or(false);
            if !is_dir {
                continue;
            }
            dirs.push((name, path, false));
        }
    }
    dirs.sort_by(|a, b| {
        let a_dot = a.0.starts_with('.');
        let b_dot = b.0.starts_with('.');
        a_dot
            .cmp(&b_dot)
            .then_with(|| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()))
    });
    dirs.truncate(MAX_BROWSE_DIRS);
    for entry in &mut dirs {
        entry.2 = dir_directly_has_env(&entry.1);
    }

    let directories: Vec<Value> = dirs
        .into_iter()
        .map(|(name, path, has_env)| {
            json!({
                "name": name,
                "path": path.to_string_lossy(),
                "has_env": has_env,
            })
        })
        .collect();

    (
        200,
        json!({
            "ok": true,
            "current_path": current.to_string_lossy(),
            "parent_path": parent_path,
            "home_path": home.map(|p| p.to_string_lossy().into_owned()),
            "suggested_scope": suggest_scope_for_dir(&current),
            "env_files": env_files,
            "directories": directories,
        }),
    )
}
