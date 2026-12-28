//! `desktop-foreign-remove --stdin`: retire the HOL Guard installs that
//! `desktop-foreign-inventory` found (`remove_foreign_installs` in
//! `guard/desktop_foreign_installs.py` before the removal moved here).
//!
//! The caller stops each venv's resident first and marks the venvs whose
//! resident would not stop; those keep their install. A `pip --user` copy is
//! uninstalled only after its interpreter confirms the package lives in its
//! own user site-packages, never in a system or distro install, and never
//! under the module that asked for the removal.
//!
//! The runtime runs with an isolated environment, so the caller sends the
//! variables a Python child needs to find its user site.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::json;

const COMMAND: &str = "desktop-foreign-remove";
const SCHEMA: &str = "desktop-foreign-remove.v1";
/// Above the 4 MiB inventory answer the request is built from.
const MAX_REQUEST_BYTES: u64 = 16 * 1024 * 1024;
const PIP_UNINSTALL_TIMEOUT: Duration = Duration::from_secs(120);
const USER_SITE_PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const PROBE_OUTPUT_LIMIT: u64 = 64 * 1024;
const NOT_INSTALLED_EXIT: i32 = 3;
const ELSEWHERE_EXIT: i32 = 4;
const OTHER_PACKAGE_EXIT: i32 = 5;
/// Prints the user site-packages that holds hol-guard. Exits 3 when the
/// interpreter has no hol-guard, 4 when the copy it imports lives elsewhere, so
/// pip is never pointed at a system or distro install, and 5 when another
/// package still provides the code the script starts.
const USER_SITE_PROBE: &str = r#"
import importlib.metadata as metadata, importlib.util, os, site, sys
sys.path = [entry for entry in sys.path if entry]
try:
    location = os.path.realpath(str(metadata.distribution("hol-guard").locate_file("")))
except metadata.PackageNotFoundError:
    spec = importlib.util.find_spec("codex_plugin_scanner")
    sys.exit(5 if spec is not None and spec.origin else 3)
user_site = os.path.realpath(site.getusersitepackages())
if location != user_site:
    sys.exit(4)
print(location)
"#;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    venvs: Vec<Venv>,
    stale_entries: Vec<String>,
    user_site: Vec<UserSite>,
    /// The resolved module that asked; its own install is never uninstalled.
    running_module: String,
    /// The variables each Python child runs with.
    environment: BTreeMap<String, String>,
    #[serde(default)]
    scope: Scope,
}

/// What a request may remove. `hol-guard repair` runs without a confirmation,
/// so it only clears entries whose package is already gone.
#[derive(Clone, Copy, Default, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Scope {
    #[default]
    All,
    Orphans,
    /// List what `Orphans` would remove and change nothing.
    OrphansPreview,
}

impl Scope {
    /// Whether `entry` was there to remove, or why it could not be removed.
    fn clear(self, entry: &str) -> Result<bool, String> {
        let cleared = if self == Self::OrphansPreview {
            fs::symlink_metadata(entry).map(|_| ())
        } else {
            fs::remove_file(entry)
        };
        match cleared {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(format!("Could not remove {entry}: {}.", strerror(&error))),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Venv {
    kind: String,
    root: String,
    entries: Vec<String>,
    /// Whether every resident this venv runs stopped.
    retired: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserSite {
    interpreter: String,
    entries: Vec<String>,
}

#[derive(Default)]
struct Removal {
    removed: Vec<(String, String)>,
    entry_dirs: BTreeSet<String>,
    notes: Vec<String>,
    /// Checks and deletions that did not finish, apart from deliberate keeps.
    failed: Vec<String>,
}

impl Removal {
    fn clear(&mut self, scope: Scope, kind: &str, entry: &str) {
        match scope.clear(entry) {
            Ok(true) => {
                self.entry_dirs.insert(parent(entry));
                self.removed.push((kind.to_owned(), entry.to_owned()));
            }
            Ok(false) => {}
            Err(error) => self.failed.push(error),
        }
    }
}

pub(crate) fn is_command(command: &str) -> bool {
    command == COMMAND
}

pub(crate) fn run_command(reader: impl Read) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "desktop_foreign_remove_request_unreadable".to_owned())?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err("desktop_foreign_remove_request_too_large".to_owned());
    }
    let request: Request = serde_json::from_slice(&bytes)
        .map_err(|_| "desktop_foreign_remove_request_invalid".to_owned())?;
    if request.schema != SCHEMA || (request.scope != Scope::All && !request.venvs.is_empty()) {
        return Err("desktop_foreign_remove_request_invalid".to_owned());
    }
    let removal = remove(&request);
    let removed: Vec<_> = removal
        .removed
        .iter()
        .map(|(kind, path)| json!({"kind": kind, "path": path}))
        .collect();
    serde_json::to_vec(&json!({
        "removed": removed,
        "removed_entry_dirs": removal.entry_dirs,
        "notes": removal.notes,
        "failed": removal.failed,
    }))
    .map_err(|_| "desktop_foreign_remove_response_unencodable".to_owned())
}

fn remove(request: &Request) -> Removal {
    let mut removal = Removal::default();
    for venv in &request.venvs {
        if !venv.retired {
            removal.notes.push(format!(
                "Kept {}: its Guard runtime is still running.",
                venv.root
            ));
            continue;
        }
        for entry in &venv.entries {
            if unlink(entry) {
                removal.entry_dirs.insert(parent(entry));
            }
        }
        if let Err(error) = remove_tree(Path::new(&venv.root)) {
            removal
                .notes
                .push(format!("Could not remove {}: {error}.", venv.root));
            continue;
        }
        removal.removed.push((venv.kind.clone(), venv.root.clone()));
    }
    for entry in &request.stale_entries {
        let path = Path::new(entry);
        if path.is_symlink() {
            match path.try_exists() {
                Ok(false) => {}
                // Another installer brought the link back since the inventory.
                Ok(true) => continue,
                Err(error) => {
                    removal
                        .failed
                        .push(format!("Could not check {entry}: {}.", strerror(&error)));
                    continue;
                }
            }
        }
        removal.clear(request.scope, "stale_link", entry);
    }
    for site in &request.user_site {
        remove_user_site(request, site, &mut removal);
    }
    removal
}

fn remove_user_site(request: &Request, site: &UserSite, removal: &mut Removal) {
    let interpreter = &site.interpreter;
    // Repair only clears what cannot start. A Python confirmed missing is that;
    // a folder that cannot be read is not.
    let missing =
        request.scope != Scope::All && matches!(Path::new(interpreter).try_exists(), Ok(false));
    let found = if missing {
        Location::NotInstalled
    } else {
        user_site_location(interpreter, &request.environment)
    };
    let location = match found {
        // An app update replaces that script; repair leaves what still starts.
        Location::OtherPackage if request.scope != Scope::All => String::new(),
        Location::NotInstalled | Location::OtherPackage => {
            // The package or its Python is gone and only the scripts remain.
            for entry in &site.entries {
                removal.clear(request.scope, "stale_script", entry);
            }
            return;
        }
        Location::UserSite(location) => location,
        Location::Unknown if request.scope != Scope::All => {
            removal.failed.push(format!(
                "Could not check whether {interpreter} still has hol-guard."
            ));
            return;
        }
        Location::Elsewhere | Location::Unknown => String::new(),
    };
    if request.scope != Scope::All {
        removal.notes.push(format!(
            "Kept hol-guard for {interpreter}: it is installed."
        ));
        return;
    }
    if location.is_empty() || Path::new(&request.running_module).starts_with(&location) {
        removal.notes.push(format!(
            "Kept hol-guard for {interpreter}: it is not a separate pip --user install."
        ));
        return;
    }
    let arguments = ["-m", "pip", "uninstall", "-y", "hol-guard"];
    match run(
        interpreter,
        &arguments,
        &request.environment,
        PIP_UNINSTALL_TIMEOUT,
        false,
    ) {
        Err(error) => removal.notes.push(format!(
            "Could not uninstall hol-guard from {interpreter}: {error}."
        )),
        Ok((status, _)) if !status.success() => removal.notes.push(format!(
            "Could not uninstall hol-guard from {interpreter}: pip exited {}.",
            exit_code(status)
        )),
        Ok(_) => {
            removal
                .removed
                .push(("pip_user".to_owned(), interpreter.clone()));
            removal.entry_dirs.extend(
                site.entries
                    .iter()
                    .filter(|entry| !Path::new(entry).exists())
                    .map(|entry| parent(entry.as_str())),
            );
        }
    }
}

enum Location {
    NotInstalled,
    UserSite(String),
    /// Installed, but not in this interpreter's user site-packages.
    Elsewhere,
    /// No hol-guard, but another package provides the same code.
    OtherPackage,
    Unknown,
}

/// `_user_site_location`: where the interpreter's hol-guard lives.
fn user_site_location(interpreter: &str, environment: &BTreeMap<String, String>) -> Location {
    let Ok((status, stdout)) = run(
        interpreter,
        &["-c", USER_SITE_PROBE],
        environment,
        USER_SITE_PROBE_TIMEOUT,
        true,
    ) else {
        return Location::Unknown;
    };
    if status.code() == Some(NOT_INSTALLED_EXIT) {
        return Location::NotInstalled;
    }
    if status.code() == Some(ELSEWHERE_EXIT) {
        return Location::Elsewhere;
    }
    if status.code() == Some(OTHER_PACKAGE_EXIT) {
        return Location::OtherPackage;
    }
    let location = String::from_utf8_lossy(&stdout).trim().to_owned();
    if status.success() && !location.is_empty() && Path::new(&location).is_absolute() {
        Location::UserSite(location)
    } else {
        Location::Unknown
    }
}

/// Runs `program` with only `environment`, stdin and stderr closed, killing
/// it at `timeout`. Captures at most `PROBE_OUTPUT_LIMIT` bytes of stdout.
fn run(
    program: &str,
    arguments: &[&str],
    environment: &BTreeMap<String, String>,
    timeout: Duration,
    capture: bool,
) -> Result<(ExitStatus, Vec<u8>), String> {
    let mut command = Command::new(program);
    command
        .args(arguments)
        .env_clear()
        .envs(environment)
        .stdin(Stdio::null())
        .stdout(if capture {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|error| strerror(&error))?;
    let (sender, receiver) = mpsc::channel();
    if let Some(stdout) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = stdout.take(PROBE_OUTPUT_LIMIT).read_to_end(&mut bytes);
            let _ = sender.send(bytes);
        });
    } else {
        let _ = sender.send(Vec::new());
    }
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("timed out after {} seconds", timeout.as_secs()));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(strerror(&error));
            }
        }
    };
    // A descendant may hold stdout open; detach the reader when it does.
    let stdout = receiver
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .unwrap_or_default();
    Ok((status, stdout))
}

/// `shutil.rmtree`, which refuses a symbolic link rather than deleting it.
fn remove_tree(root: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(root).map_err(|error| strerror(&error))?;
    if metadata.file_type().is_symlink() {
        return Err("Cannot call rmtree on a symbolic link".to_owned());
    }
    fs::remove_dir_all(root).map_err(|error| strerror(&error))
}

fn unlink(path: &str) -> bool {
    fs::remove_file(path).is_ok()
}

fn parent(path: &str) -> String {
    Path::new(path)
        .parent()
        .map(|parent| parent.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The OS message alone, as `OSError.strerror` reads it.
fn strerror(error: &io::Error) -> String {
    let text = error.to_string();
    match text.rfind(" (os error ") {
        Some(index) if text.ends_with(')') => text[..index].to_owned(),
        _ => text,
    }
}

fn exit_code(status: ExitStatus) -> i32 {
    // A signal-killed pip reads as Python's negative returncode.
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return -signal;
        }
    }
    status.code().unwrap_or(-1)
}

#[cfg(test)]
#[path = "desktop_foreign_remove_tests.rs"]
mod tests;
