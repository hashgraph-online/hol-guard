//! The files a browser upload sends, as the approval card lists them (BPN-T064, PRD C6).
//!
//! The card names each file relative to the workspace with its size. A file outside the
//! workspace, and a secret-shaped file (environment files, keys, credential stores, browser
//! profile folders, Guard's own folder), is strict: an upload always asks, and a strict file
//! never takes a site grant. The listing reads every argument a driver may take a path from, so
//! an extra field cannot hide a file behind the one the card shows.

use std::path::{Component, Path, PathBuf};

use serde_json::{Map, Value};

use guard_contracts::{BrowserCardFileV1, BrowserUploadStrictV1, BROWSER_CARD_MAX_FILES};

/// Argument names a browser driver reads a file path from, in the order the card lists them.
const FILE_KEYS: [&str; 6] = [
    "paths",
    "filePath",
    "filePaths",
    "filename",
    "files",
    "path",
];

/// Files in a browser profile that hold sign-ins, saved passwords or form data.
/// Private SSH key names. A file read may name these freely, but sending one to a site always
/// asks.
const SSH_KEY_FILES: [&str; 4] = ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];
const BROWSER_PROFILE_FILES: [&str; 8] = [
    "Cookies",
    "Login Data",
    "Login Data For Account",
    "Web Data",
    "Local State",
    "cookies.sqlite",
    "key4.db",
    "logins.json",
];

/// What an upload card lists.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UploadFiles {
    pub files: Vec<BrowserCardFileV1>,
    /// Files past the listed ones.
    pub more: usize,
    /// Files past the listed ones that are strict.
    pub more_strict: usize,
}

/// Lists the files one upload call sends. `workspace` is the folder the agent works in;
/// relative paths resolve against it.
#[must_use]
pub fn upload_files(
    arguments: &Map<String, Value>,
    workspace: Option<&Path>,
    home: Option<&Path>,
) -> UploadFiles {
    upload_files_marking(arguments, workspace, home, |_| false)
}

/// Like [`upload_files`], with `secret` naming paths the caller already knows are secret-shaped
/// (one the hook redacted, say), listed or counted past the list.
#[must_use]
pub fn upload_files_marking(
    arguments: &Map<String, Value>,
    workspace: Option<&Path>,
    home: Option<&Path>,
    secret: impl Fn(&str) -> bool,
) -> UploadFiles {
    let workspace = workspace.map(resolved);
    let home = home.map(resolved);
    let guard_home = crate::browser_guard_origin::current_guard_home().map(|path| resolved(&path));
    let mut listed = UploadFiles::default();
    for text in FILE_KEYS
        .iter()
        .flat_map(|key| paths_of(arguments.get(*key)))
    {
        let mut file = describe(
            text,
            workspace.as_deref(),
            home.as_deref(),
            guard_home.as_deref(),
            true,
        );
        if secret(text) {
            file.strict = Some(BrowserUploadStrictV1::SecretShaped);
        }
        if listed.files.len() < BROWSER_CARD_MAX_FILES {
            listed.files.push(file);
        } else {
            listed.more += 1;
            listed.more_strict += usize::from(file.strict.is_some());
        }
    }
    listed
}

/// Every file one upload call names, as real paths.
pub(crate) fn upload_paths(
    arguments: &Map<String, Value>,
    workspace: Option<&Path>,
    home: Option<&Path>,
) -> Vec<PathBuf> {
    FILE_KEYS
        .iter()
        .flat_map(|key| paths_of(arguments.get(*key)))
        .map(|text| {
            let path = expand_home(text, home);
            match workspace {
                Some(root) if path.is_relative() => root.join(path),
                _ => path,
            }
        })
        .collect()
}

/// Whether every name in the call is the name the browser opens. The list leaves out spaces around
/// a name, and a file may carry such a name.
pub(crate) fn names_are_exact(arguments: &Map<String, Value>) -> bool {
    let exact = |text: &str| !text.is_empty() && text.trim() == text;
    FILE_KEYS.iter().all(|key| match arguments.get(*key) {
        Some(Value::String(text)) => exact(text),
        Some(Value::Array(items)) => items.iter().all(|item| item.as_str().is_some_and(exact)),
        None | Some(Value::Null) => true,
        Some(_) => false,
    })
}

fn paths_of(value: Option<&Value>) -> Vec<&str> {
    let texts = match value {
        Some(Value::String(text)) => vec![text.as_str()],
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    texts
        .into_iter()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .collect()
}

/// The full path and card metadata of a sign-in file. Never stat its size if classified strict.
/// Nothing here opens the file.
pub(crate) fn one_file(
    text: &str,
    workspace: Option<&Path>,
    home: Option<&Path>,
) -> (PathBuf, BrowserCardFileV1) {
    let workspace = workspace.map(resolved);
    let home = home.map(resolved);
    let guard_home = crate::browser_guard_origin::current_guard_home().map(|path| resolved(&path));
    let given = expand_home(text, home.as_deref());
    let full = match workspace.as_deref() {
        Some(root) if given.is_relative() => root.join(given),
        _ => given,
    };
    let file = describe(
        text,
        workspace.as_deref(),
        home.as_deref(),
        guard_home.as_deref(),
        false,
    );
    (full, file)
}

fn describe(
    text: &str,
    workspace: Option<&Path>,
    home: Option<&Path>,
    guard_home: Option<&Path>,
    include_strict_size: bool,
) -> BrowserCardFileV1 {
    let given = expand_home(text, home);
    let joined = match workspace {
        Some(root) if given.is_relative() => root.join(&given),
        _ => given,
    };
    let path = resolved(&joined);
    let inside = workspace.and_then(|root| path.strip_prefix(root).ok());
    // A link is judged by its own name and by the file it leads to: either can be secret-shaped.
    let named = folded(&joined);
    let secret = [named.as_path(), path.as_path()].iter().any(|candidate| {
        guard_home.is_some_and(|guard| candidate.starts_with(guard))
            || browser_profile_file(candidate)
            || crate::sfrs_requests::classify_sensitive_path(
                &candidate.to_string_lossy(),
                workspace,
                home,
            )
            .is_some()
    });
    let strict = if secret {
        Some(BrowserUploadStrictV1::SecretShaped)
    } else if inside.is_none() {
        Some(BrowserUploadStrictV1::OutsideWorkspace)
    } else {
        None
    };
    // Sign-in cards do not need size metadata from restricted paths.
    let size = if strict.is_some() && !include_strict_size {
        None
    } else {
        std::fs::metadata(&path)
            .ok()
            .filter(std::fs::Metadata::is_file)
            .map(|metadata| metadata.len())
    };
    BrowserCardFileV1 {
        name: display_name(&path, inside, home),
        size,
        strict,
    }
}

fn display_name(path: &Path, inside: Option<&Path>, home: Option<&Path>) -> String {
    if let Some(relative) = inside.filter(|relative| !relative.as_os_str().is_empty()) {
        return shown(relative);
    }
    if let Some(relative) = home.and_then(|home| path.strip_prefix(home).ok()) {
        return format!("~/{}", shown(relative));
    }
    shown(path)
}

/// The path as a card shows it, with `/` between its folders on Windows too.
fn shown(path: &Path) -> String {
    let text = path.to_string_lossy();
    if cfg!(windows) {
        text.replace('\\', "/")
    } else {
        text.into_owned()
    }
}

fn expand_home(text: &str, home: Option<&Path>) -> PathBuf {
    match (text.strip_prefix("~/"), home) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(text),
    }
}

/// A browser's own store of signed-in sessions, saved passwords or form data.
fn browser_profile_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| BROWSER_PROFILE_FILES.contains(&name) || SSH_KEY_FILES.contains(&name))
}

/// The real path when it exists, else the path with `.` and `..` folded away.
fn resolved(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| folded(path))
}

/// The path with `.` and `..` folded away, links left as named.
fn folded(path: &Path) -> PathBuf {
    let mut folded = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                folded.pop();
            }
            other => folded.push(other),
        }
    }
    folded
}

#[cfg(test)]
#[path = "browser_upload_files_tests.rs"]
mod tests;
