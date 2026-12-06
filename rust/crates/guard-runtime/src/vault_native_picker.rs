//! Native OS file and folder picker for Vault `.env` import.
//!
//! Launches the operating system's own file/folder dialog from the local daemon
//! so hidden `.env` files are visible by default on macOS (`with invisibles`)
//! and folder picks return only the selected directory path without forcing a
//! browser to recursively enumerate `node_modules`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};

use crate::vault_path_browse::{expand_home, user_home_dir};

pub(crate) const PATH_PICK_NATIVE: &str = "/v1/vault/pick-native";

const PICKER_TIMEOUT: Duration = Duration::from_secs(150);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

static PICKER_ACTIVE: AtomicBool = AtomicBool::new(false);

struct PickerGuard;

impl PickerGuard {
    fn try_acquire() -> Option<Self> {
        PICKER_ACTIVE
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| Self)
    }
}

impl Drop for PickerGuard {
    fn drop(&mut self) {
        PICKER_ACTIVE.store(false, Ordering::Release);
    }
}

#[derive(Deserialize)]
struct PickRequest {
    #[serde(default = "default_mode")]
    mode: String,
    #[serde(default)]
    start_path: String,
}

fn default_mode() -> String {
    "folder".to_owned()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PickMode {
    File,
    Folder,
}

impl PickMode {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "file" => Some(Self::File),
            "folder" => Some(Self::Folder),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Folder => "folder",
        }
    }
}

enum PickerOutcome {
    Selected(String),
    Cancelled,
    Unavailable(&'static str),
    TimedOut,
    Failed(&'static str),
}

fn resolve_start_dir(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if !trimmed.is_empty() {
        let candidate = expand_home(trimmed);
        if candidate.is_dir() {
            return Some(fs::canonicalize(&candidate).unwrap_or(candidate));
        }
        if let Some(parent) = candidate.parent() {
            if parent.is_dir() {
                return Some(fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf()));
            }
        }
    }
    user_home_dir().filter(|dir| dir.is_dir())
}

fn wait_with_timeout(
    mut child: std::process::Child,
    timeout: Duration,
) -> Result<std::process::Output, PickerOutcome> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                return child
                    .wait_with_output()
                    .map_err(|_| PickerOutcome::Failed("native_picker_failed"));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(PickerOutcome::TimedOut);
                }
                thread::sleep(POLL_INTERVAL);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(PickerOutcome::Failed("native_picker_failed"));
            }
        }
    }
}

fn is_drive_root(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() == 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

fn normalize_selected_path(raw: &str, mode: PickMode) -> Option<String> {
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return None;
    }
    let normalized = if mode == PickMode::Folder
        && trimmed.len() > 1
        && !is_drive_root(trimmed)
        && Path::new(trimmed).parent().is_some()
    {
        trimmed.trim_end_matches(std::path::is_separator)
    } else {
        trimmed
    };
    let path = Path::new(normalized);
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    Some(resolved.to_string_lossy().into_owned())
}

#[cfg(target_os = "macos")]
fn invoke_native_picker(mode: PickMode, start_dir: Option<&Path>) -> PickerOutcome {
    let prompt = match mode {
        PickMode::File => "Select a .env file to seal in HOL Guard Vault",
        PickMode::Folder => "Choose a project folder containing a .env file",
    };
    let choose_cmd = match mode {
        PickMode::File => "choose file",
        PickMode::Folder => "choose folder",
    };

    let mut command = Command::new("/usr/bin/osascript");
    if let Some(dir) = start_dir {
        let script = format!(
            "on run argv\n\
               set startDir to POSIX file (item 1 of argv) as alias\n\
               tell current application\n\
                 activate\n\
                 POSIX path of ({choose_cmd} with prompt \"{prompt}\" default location startDir with invisibles)\n\
               end tell\n\
             end run"
        );
        command.arg("-e").arg(script).arg("--").arg(dir);
    } else {
        let script = format!(
            "tell current application\n\
               activate\n\
               POSIX path of ({choose_cmd} with prompt \"{prompt}\" with invisibles)\n\
             end tell"
        );
        command.arg("-e").arg(script);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let child = match command.spawn() {
        Ok(child) => child,
        Err(_) => return PickerOutcome::Unavailable("native_picker_unavailable"),
    };
    let output = match wait_with_timeout(child, PICKER_TIMEOUT) {
        Ok(output) => output,
        Err(outcome) => return outcome,
    };
    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        return match normalize_selected_path(&stdout, mode) {
            Some(path) => PickerOutcome::Selected(path),
            None => PickerOutcome::Cancelled,
        };
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("-128") || stderr.to_ascii_lowercase().contains("user canceled") {
        PickerOutcome::Cancelled
    } else if stderr.contains("-1713") || stderr.contains("No user interaction allowed") {
        PickerOutcome::Unavailable("native_picker_unavailable")
    } else {
        PickerOutcome::Failed("native_picker_failed")
    }
}

#[cfg(target_os = "linux")]
fn invoke_native_picker(mode: PickMode, start_dir: Option<&Path>) -> PickerOutcome {
    let has_display =
        std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some();
    if !has_display {
        return PickerOutcome::Unavailable("native_picker_unavailable");
    }
    let mut command = Command::new("zenity");
    command.arg("--file-selection");
    if mode == PickMode::Folder {
        command.arg("--directory");
        command.arg("--title=Choose a project folder containing a .env file");
    } else {
        command.arg("--title=Select a .env file to seal in HOL Guard Vault");
    }
    if let Some(dir) = start_dir {
        let mut with_sep = dir.to_string_lossy().into_owned();
        if !with_sep.ends_with('/') {
            with_sep.push('/');
        }
        command.arg(format!("--filename={with_sep}"));
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = match command.spawn() {
        Ok(child) => child,
        Err(_) => return PickerOutcome::Unavailable("native_picker_unavailable"),
    };
    let output = match wait_with_timeout(child, PICKER_TIMEOUT) {
        Ok(output) => output,
        Err(outcome) => return outcome,
    };
    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        return match normalize_selected_path(&stdout, mode) {
            Some(path) => PickerOutcome::Selected(path),
            None => PickerOutcome::Cancelled,
        };
    }
    let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
    if stderr.contains("cannot open display")
        || stderr.contains("unable to init server")
        || stderr.contains("failed to connect to display")
    {
        PickerOutcome::Unavailable("native_picker_unavailable")
    } else if output.status.code() == Some(1) {
        PickerOutcome::Cancelled
    } else {
        PickerOutcome::Failed("native_picker_failed")
    }
}

#[cfg(target_os = "windows")]
fn invoke_native_picker(mode: PickMode, start_dir: Option<&Path>) -> PickerOutcome {
    let script = match mode {
        PickMode::Folder => {
            "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); \
             Add-Type -AssemblyName System.Windows.Forms; \
             $d = New-Object System.Windows.Forms.FolderBrowserDialog; \
             $d.Description = 'Choose a project folder containing a .env file'; \
             if ($env:GUARD_PICKER_START) { $d.SelectedPath = $env:GUARD_PICKER_START }; \
             if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $d.SelectedPath }"
        }
        PickMode::File => {
            "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); \
             Add-Type -AssemblyName System.Windows.Forms; \
             $d = New-Object System.Windows.Forms.OpenFileDialog; \
             $d.Title = 'Select a .env file to seal in HOL Guard Vault'; \
             $d.Filter = 'All files (*.*)|*.*'; \
             if ($env:GUARD_PICKER_START) { $d.InitialDirectory = $env:GUARD_PICKER_START }; \
             if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $d.FileName }"
        }
    };
    let mut command = Command::new("powershell");
    command
        .args(["-NoProfile", "-NonInteractive", "-STA", "-Command", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = start_dir {
        command.env("GUARD_PICKER_START", dir);
    }
    let child = match command.spawn() {
        Ok(child) => child,
        Err(_) => return PickerOutcome::Unavailable("native_picker_unavailable"),
    };
    let output = match wait_with_timeout(child, PICKER_TIMEOUT) {
        Ok(output) => output,
        Err(outcome) => return outcome,
    };
    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        return match normalize_selected_path(&stdout, mode) {
            Some(path) => PickerOutcome::Selected(path),
            None => PickerOutcome::Cancelled,
        };
    }
    PickerOutcome::Unavailable("native_picker_unavailable")
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn invoke_native_picker(_mode: PickMode, _start_dir: Option<&Path>) -> PickerOutcome {
    PickerOutcome::Unavailable("native_picker_unavailable")
}

pub(crate) fn pick(body: &[u8]) -> (u16, Value) {
    let request: PickRequest = if body.is_empty() {
        PickRequest {
            mode: default_mode(),
            start_path: String::new(),
        }
    } else {
        match serde_json::from_slice(body) {
            Ok(request) => request,
            Err(_) => {
                return (
                    400,
                    json!({"ok": false, "error": "vault_pick_payload_invalid"}),
                );
            }
        }
    };
    let Some(mode) = PickMode::parse(&request.mode) else {
        return (
            400,
            json!({"ok": false, "error": "vault_pick_mode_invalid"}),
        );
    };
    let Some(_guard) = PickerGuard::try_acquire() else {
        return (
            409,
            json!({
                "ok": false,
                "error": "native_picker_busy",
                "detail": "A system file selector is already open. Finish or cancel it first.",
            }),
        );
    };
    let start_dir = resolve_start_dir(&request.start_path);
    match invoke_native_picker(mode, start_dir.as_deref()) {
        PickerOutcome::Selected(path) => (
            200,
            json!({
                "ok": true,
                "cancelled": false,
                "kind": mode.as_str(),
                "path": path,
            }),
        ),
        PickerOutcome::Cancelled => (
            200,
            json!({
                "ok": true,
                "cancelled": true,
                "kind": mode.as_str(),
            }),
        ),
        PickerOutcome::TimedOut => (
            408,
            json!({
                "ok": false,
                "error": "native_picker_timeout",
                "detail": "The system file selector timed out before a selection was made.",
            }),
        ),
        PickerOutcome::Unavailable(code) => (
            501,
            json!({
                "ok": false,
                "error": code,
                "detail": "The native OS selector is unavailable in this session. Use the folder browser or path box below.",
            }),
        ),
        PickerOutcome::Failed(code) => (
            500,
            json!({
                "ok": false,
                "error": code,
                "detail": "Guard could not open the system file selector. Use the folder browser or path box below.",
            }),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault_routes::owns;

    #[test]
    fn route_owned_and_validates_mode() {
        assert!(owns("POST", PATH_PICK_NATIVE));
        assert!(!owns("GET", PATH_PICK_NATIVE));
        let (status, answer) = pick(br#"{"mode":"invalid"}"#);
        assert_eq!(status, 400);
        assert_eq!(answer["error"], "vault_pick_mode_invalid");
        let (status, answer) = pick(b"not-json");
        assert_eq!(status, 400);
        assert_eq!(answer["error"], "vault_pick_payload_invalid");
    }

    #[test]
    fn resolves_start_dir_from_file_or_folder() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(".env");
        fs::write(&file, "A=1\n").unwrap();
        let resolved_dir = resolve_start_dir(dir.path().to_str().unwrap()).unwrap();
        let resolved_from_file = resolve_start_dir(file.to_str().unwrap()).unwrap();
        assert_eq!(resolved_dir, resolved_from_file);
    }

    #[test]
    fn normalize_selected_path_preserves_drive_roots_whitespace_and_trims_subfolders() {
        let dir = tempfile::tempdir().unwrap();
        let with_slash = format!("{}/\n", dir.path().display());
        let normalized = normalize_selected_path(&with_slash, PickMode::Folder).unwrap();
        assert!(!normalized.ends_with('/'));
        assert!(is_drive_root("C:\\"));
        assert!(is_drive_root("D:/"));
        assert!(!is_drive_root("C:\\proj"));
        let root = normalize_selected_path("C:\\\r\n", PickMode::Folder).unwrap();
        assert!(root.ends_with("C:\\"), "unexpected root: {root}");
        let trailing_space = normalize_selected_path("/tmp/nonexistent-dir \n", PickMode::Folder);
        assert_eq!(trailing_space.as_deref(), Some("/tmp/nonexistent-dir "));
    }

    #[test]
    fn concurrent_picker_is_rejected_with_409() {
        let _active = PickerGuard::try_acquire().unwrap();
        let (status, answer) = pick(br#"{"mode":"folder"}"#);
        assert_eq!(status, 409);
        assert_eq!(answer["error"], "native_picker_busy");
    }
}
