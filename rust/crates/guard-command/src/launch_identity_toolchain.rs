//! Which toolchain a rustup proxy starts, bound into the launch identity.
//!
//! `cargo` in rustup's `bin` folder is rustup itself. It starts the `cargo` of
//! the toolchain that the environment, the project or the user's settings
//! select, so the proxy's own digest does not say which program runs. An
//! approval therefore binds everything that takes part in that choice and the
//! file identity of each program it can choose.

use std::fs;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::launch_identity_common::sha256_hex;

const MAX_SETTINGS_BYTES: u64 = 256 * 1024;
const MAX_TOOLCHAINS: usize = 1024;

/// The text of a settings file, empty when there is none. `None` when it is
/// there but can not be read in full.
fn settings_text(path: &Path) -> Option<String> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Some(String::new())
        }
        Err(_) => return None,
    };
    if !metadata.is_file() || metadata.len() > MAX_SETTINGS_BYTES {
        return None;
    }
    let mut text = String::new();
    fs::File::open(path)
        .ok()?
        .take(MAX_SETTINGS_BYTES + 1)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() as u64 <= MAX_SETTINGS_BYTES).then_some(text)
}

/// The identity of one toolchain's program, null when it has none. Replacing
/// or rewriting the file changes it.
fn program_state(program: &Path) -> Option<Value> {
    let metadata = match fs::metadata(program) {
        Ok(metadata) => metadata,
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Some(Value::Null)
        }
        Err(_) => return None,
    };
    Some(json!([
        program.canonicalize().ok()?.to_str()?,
        metadata.dev(),
        metadata.ino(),
        metadata.size(),
        [metadata.mtime(), metadata.mtime_nsec()],
        [metadata.ctime(), metadata.ctime_nsec()],
        metadata.mode(),
    ]))
}

/// Whether `program`, started as `tool`, is rustup standing in for the tool.
fn is_proxy(program: &Path, tool: &str) -> bool {
    if tool.starts_with("rustup") {
        return false;
    }
    let named = program
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("rustup"));
    // The proxies may also be second names of the same file.
    named
        || program
            .parent()
            .and_then(|folder| fs::metadata(folder.join("rustup")).ok())
            .zip(fs::metadata(program).ok())
            .is_some_and(|(rustup, own)| (rustup.dev(), rustup.ino()) == (own.dev(), own.ino()))
}

/// The folder a toolchain file names outside the ones rustup lists.
fn named_folder(text: &str, folder: &Path) -> Option<PathBuf> {
    let file = toml::from_str::<toml::Table>(text).ok()?;
    let path = file.get("toolchain")?.get("path")?.as_str()?;
    Some(folder.join(path))
}

/// Digest of what selects the toolchain and of the programs it can select.
/// `Some(None)` when the program is not a rustup proxy; `None` when the
/// selection can not be told.
pub(super) fn toolchain_digest(
    program: &Path,
    tool: &str,
    args: &[String],
    environment: &Map<String, Value>,
    home: Option<&Path>,
    cwd: &Path,
) -> Option<Option<String>> {
    if !is_proxy(program, tool) {
        return Some(None);
    }
    let value = |name: &str| {
        environment
            .get(name)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
    };
    let rustup_home = match value("RUSTUP_HOME") {
        Some(path) => cwd.join(path),
        None => value("HOME").map(Path::new).or(home)?.join(".rustup"),
    };
    let named = value("RUSTUP_TOOLCHAIN").unwrap_or_default();
    let mut folders = Vec::new();
    // A toolchain can be given as a folder, in the variable or as `+FOLDER`.
    let asked = args.first().and_then(|word| word.strip_prefix('+'));
    for name in [Some(named), asked].into_iter().flatten() {
        if name.contains('/') {
            folders.push(cwd.join(name));
        }
    }
    let mut chosen = Vec::new();
    for folder in cwd.ancestors() {
        for name in ["rust-toolchain", "rust-toolchain.toml"] {
            let text = settings_text(&folder.join(name))?;
            folders.extend(named_folder(&text, folder));
            chosen.push(text);
        }
    }
    let mut programs = Vec::new();
    match fs::read_dir(rustup_home.join("toolchains")) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.ok()?;
                let state = program_state(&entry.path().join("bin").join(tool))?;
                programs.push((entry.file_name().to_str()?.to_owned(), state));
                if programs.len() > MAX_TOOLCHAINS {
                    return None;
                }
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    programs.sort_by(|left, right| left.0.cmp(&right.0));
    for folder in folders {
        let state = program_state(&folder.join("bin").join(tool))?;
        programs.push((folder.to_str()?.to_owned(), state));
    }
    let defaults = settings_text(&rustup_home.join("settings.toml"))?;
    let selection = json!([named, rustup_home.to_str()?, chosen, defaults, programs]);
    Some(Some(sha256_hex(selection.to_string().as_bytes())))
}
