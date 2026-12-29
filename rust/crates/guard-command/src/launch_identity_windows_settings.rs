//! Settings outside a program that decide what it starts on Windows.
//!
//! npm's launcher asks npm for its global prefix and starts the npm installed
//! there; rustup's `cargo.exe` starts the cargo of the selected toolchain.
//! Settings that can not be read, or that choose a place this module does not
//! follow, leave the launch unproven, so it is asked about again.

use std::io::{ErrorKind, Read};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::content_digest;
use crate::launch_identity_common::sha256_hex;
use guard_runtime_windows_process::open_bound_executable_file;

const MAX_SETTINGS_BYTES: u64 = 256 * 1024;
const MAX_TOOLCHAINS: usize = 256;
const MAX_TOOLCHAIN_BYTES: u64 = 512 * 1024 * 1024;

/// The one value of a variable, compared without case. `None` when two
/// spellings disagree; `Some("")` when it is not set.
pub(super) fn environment_value<'a>(
    launch_env: Option<&'a Value>,
    wanted: &str,
) -> Option<&'a str> {
    let mut found: Option<&str> = None;
    for (name, value) in launch_env.and_then(Value::as_object).into_iter().flatten() {
        if !name.eq_ignore_ascii_case(wanted) {
            continue;
        }
        let value = value.as_str()?;
        if found.is_some_and(|previous| previous != value) {
            return None;
        }
        found = Some(value);
    }
    Some(found.unwrap_or(""))
}

fn absolute<'a>(launch_env: Option<&'a Value>, name: &str) -> Option<&'a Path> {
    Some(Path::new(environment_value(launch_env, name)?)).filter(|path| path.is_absolute())
}

/// The text of a settings file, empty when there is none. `None` when it can
/// not be read whole.
fn settings_text(path: &Path) -> Option<String> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Some(String::new()),
        Err(_) => return None,
    };
    let mut bytes = Vec::new();
    file.take(MAX_SETTINGS_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= MAX_SETTINGS_BYTES).then_some(())?;
    String::from_utf8(bytes).ok()
}

/// Whether a setting's name moves npm's global prefix or names another
/// settings file. A name built from a variable could be any of them.
fn moves_prefix(name: &str) -> bool {
    let plain: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    name.contains('$') || matches!(plain.as_str(), "prefix" | "userconfig" | "globalconfig")
}

fn moving_lines(text: &str) -> impl Iterator<Item = &str> {
    text.split(['\r', '\n'])
        // npm skips these before it looks for a name.
        .filter(|line| !line.trim_start().starts_with(['#', ';']))
        .filter(|line| moves_prefix(line.split('=').next().unwrap_or("")))
}

/// The script npm's launcher starts: the one under the global prefix when it
/// exists there, otherwise the one beside the launcher. Only npm's own two
/// defaults are followed: `%APPDATA%\npm`, which its Windows installer writes
/// to the bundled `npmrc`, and the directory of the Node that runs it.
pub(super) fn npm_script(
    directory: &Path,
    node: &Path,
    script: &str,
    launch_env: Option<&Value>,
    launch_cwd: &Path,
) -> Option<PathBuf> {
    let set = launch_env.and_then(Value::as_object).into_iter().flatten();
    for (name, value) in set {
        let lowered = name.to_ascii_lowercase();
        let moves = lowered == "prefix"
            || lowered
                .strip_prefix("npm_config_")
                .is_some_and(moves_prefix);
        if moves && value.as_str() != Some("") {
            return None;
        }
    }
    let bundled = settings_text(&directory.join(r"node_modules\npm\npmrc"))?;
    let mut uses_profile = false;
    for line in moving_lines(&bundled) {
        if !line
            .replace(' ', "")
            .eq_ignore_ascii_case(r"prefix=${APPDATA}\npm")
        {
            return None;
        }
        uses_profile = true;
    }
    let prefix = if uses_profile {
        absolute(launch_env, "APPDATA")?.join("npm")
    } else {
        node.parent()?.to_path_buf()
    };
    let home = absolute(launch_env, "USERPROFILE")?;
    let projects = launch_cwd.ancestors().map(|folder| folder.join(".npmrc"));
    for path in projects.chain([home.join(".npmrc"), prefix.join(r"etc\npmrc")]) {
        if moving_lines(&settings_text(&path)?).next().is_some() {
            return None;
        }
    }
    let candidate = prefix.join(script);
    match candidate.try_exists() {
        Ok(true) => Some(candidate),
        Ok(false) => Some(directory.join(script)),
        Err(_) => None,
    }
}

fn names_folder(text: &str) -> bool {
    text.contains(['/', '\\']) || text.contains("path")
}

/// Whether a toolchain file picks a toolchain by its folder, which is outside
/// the ones rustup lists. A file on one line may be a bare channel name, and
/// one that does not parse is judged by its text.
fn selects_folder(text: &str) -> bool {
    let several = text.trim().lines().count() > 1;
    let Some(file) = toml::from_str::<toml::Table>(text).ok().filter(|_| several) else {
        return names_folder(text);
    };
    match file.get("toolchain") {
        None => false,
        Some(toml::Value::Table(chosen)) => {
            chosen.contains_key("path")
                || chosen.get("channel").is_some_and(|channel| {
                    !channel.as_str().is_some_and(|name| !names_folder(name))
                })
        }
        Some(_) => true,
    }
}

/// Digest of everything that selects the toolchain rustup's `cargo.exe` runs,
/// and of the cargo programs it can select. `Some(None)` when `cargo` is not
/// rustup's; `None` when the selection can not be told.
pub(super) fn toolchain_digest(
    programs: [&Path; 2],
    launch_env: Option<&Value>,
    launch_cwd: &Path,
) -> Option<Option<String>> {
    let mut proxy = false;
    for program in programs {
        proxy |= program.parent()?.join("rustup.exe").try_exists().ok()?;
    }
    if !proxy {
        return Some(None);
    }
    let named = environment_value(launch_env, "RUSTUP_TOOLCHAIN")?;
    let home = match environment_value(launch_env, "RUSTUP_HOME")? {
        "" => absolute(launch_env, "USERPROFILE")?.join(".rustup"),
        _ => absolute(launch_env, "RUSTUP_HOME")?.to_path_buf(),
    };
    let mut chosen = Vec::new();
    for folder in launch_cwd.ancestors() {
        for name in ["rust-toolchain.toml", "rust-toolchain"] {
            chosen.push(settings_text(&folder.join(name))?);
        }
    }
    if names_folder(named) || chosen.iter().any(|text| selects_folder(text)) {
        return None;
    }
    let mut installed = Vec::new();
    let mut hashed = 0;
    for entry in std::fs::read_dir(home.join("toolchains")).ok()? {
        let entry = entry.ok()?;
        let program = entry.path().join(r"bin\cargo.exe");
        let state = match std::fs::metadata(&program) {
            Ok(_) => {
                let program = program.canonicalize().ok()?;
                let file = open_bound_executable_file(&program).ok()?;
                let size = file.metadata().ok()?.file_size();
                hashed += size;
                (hashed <= MAX_TOOLCHAIN_BYTES).then_some(())?;
                json!(content_digest(&file, size).ok()?)
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Value::Null,
            Err(_) => return None,
        };
        installed.push((entry.file_name().to_str()?.to_owned(), state));
        if installed.len() > MAX_TOOLCHAINS {
            return None;
        }
    }
    installed.sort_by(|left, right| left.0.cmp(&right.0));
    let defaults = settings_text(&home.join("settings.toml"))?;
    let selection = json!([named, home.to_str()?, chosen, defaults, installed]);
    Some(Some(sha256_hex(selection.to_string().as_bytes())))
}
