//! What a package manager launch runs on Windows, bound so an approval can be
//! reused.
//!
//! A native package manager is its own entrypoint. A `.cmd` launcher in one of
//! the known templates (`launch_identity_windows_launcher.rs`) is bound with
//! the Node executable and the script it starts, and is launched as
//! `node.exe script.js args…`, so no argument ever reaches `cmd.exe`. Anything
//! else keeps the unproven entrypoint and its fresh nonce.
//!
//! Only the package paths ask for this binding; an MCP launch never gets one.

use std::io::Read;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::launch_identity_common::{launch_argv_digest, sha256_hex};
use crate::launch_identity_node_options::launch_binding;
use crate::launch_identity_windows::{content_digest, executable_identity, plain_path};
use crate::launch_identity_windows_launcher::recognised;

const NATIVE_KIND: &str = "package-manager-executable";
const LAUNCHER_KIND: &str = "node-launcher-script";
const MAX_LAUNCHER_BYTES: u64 = 16 * 1024;
const MAX_NPMRC_BYTES: u64 = 64 * 1024;

/// Managers that ship as one native program on Windows.
const NATIVE_MANAGERS: &[&str] = &["bun", "bunx", "cargo", "go", "pnpm", "uv", "uvx"];

/// The one value of a variable, compared without case. `None` when two
/// spellings disagree; `Some("")` when it is not set.
fn environment_value<'a>(launch_env: Option<&'a Value>, wanted: &str) -> Option<&'a str> {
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

fn field<'a>(identity: &'a Value, name: &str) -> Option<&'a str> {
    identity.get(name).and_then(Value::as_str)
}

fn lowered_name(path: &Path) -> Option<String> {
    Some(path.file_name()?.to_str()?.to_ascii_lowercase())
}

/// Whether a native program only forwards to another one chosen elsewhere:
/// scoop writes `<name>.shim` beside it, volta and chocolatey keep theirs in
/// one directory. Its own bytes then do not say what runs.
fn forwards_elsewhere(path: &Path) -> bool {
    let Some(directory) = path.parent() else {
        return true;
    };
    let beside = |name: &str| !matches!(directory.join(name).try_exists(), Ok(false));
    let chocolatey = path.components().any(|part| {
        part.as_os_str()
            .to_str()
            .is_none_or(|name| name.eq_ignore_ascii_case("chocolatey"))
    });
    chocolatey
        || !matches!(path.with_extension("shim").try_exists(), Ok(false))
        || beside("volta-shim.exe")
        || beside("volta.exe")
}

/// A verified native program called `stem`, under both the path that was
/// searched and the file it resolves to.
fn direct_program(identity: &Value, stem: &str) -> Option<()> {
    let expected = format!("{stem}.exe");
    if field(identity, "status") != Some("verified")
        || field(identity, "file_format") != Some("native")
    {
        return None;
    }
    for name in ["launch_path", "path"] {
        let path = Path::new(field(identity, name)?);
        if lowered_name(path)? != expected || forwards_elsewhere(path) {
            return None;
        }
    }
    Some(())
}

/// Identity of a script file: its resolved path, bytes and file id.
fn script_identity(path: &Path) -> Option<Value> {
    let canonical = path.canonicalize().ok()?;
    let file = guard_runtime_windows_process::open_bound_executable_file(&canonical).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    let digest = content_digest(&file, metadata.file_size()).ok()?;
    let mut identity = Map::new();
    identity.insert("path".into(), json!(plain_path(&canonical)?));
    identity.insert(
        "file_id".into(),
        json!(guard_runtime_windows_process::handle_file_id(&file)
            .ok()?
            .to_hex()),
    );
    identity.insert("size".into(), json!(metadata.file_size()));
    identity.insert("modified_time".into(), json!(metadata.last_write_time()));
    identity.insert("sha256".into(), json!(digest));
    identity.insert("status".into(), json!("verified"));
    Some(Value::Object(identity))
}

fn small_file(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

/// npm's Windows installer sets the global prefix to `%APPDATA%\npm` in the
/// bundled `npmrc`; an npm upgraded there is the one the launcher starts.
fn global_prefix_script(
    directory: &Path,
    script: &str,
    launch_env: Option<&Value>,
) -> Option<PathBuf> {
    let npmrc = small_file(&directory.join(r"node_modules\npm\npmrc"), MAX_NPMRC_BYTES)?;
    let uses_profile = String::from_utf8(npmrc).ok()?.lines().any(|line| {
        line.replace(' ', "")
            .eq_ignore_ascii_case(r"prefix=${APPDATA}\npm")
    });
    let base = environment_value(launch_env, "APPDATA").filter(|base| !base.is_empty())?;
    let candidate = Path::new(base).join("npm").join(script);
    (uses_profile && Path::new(base).is_absolute() && candidate.is_file()).then_some(candidate)
}

fn launcher_entrypoint(
    executable: &Value,
    search_path: Option<&str>,
    launch_env: Option<&Value>,
    launch_cwd: &Path,
) -> Option<Map<String, Value>> {
    let canonical = Path::new(field(executable, "path")?);
    let launched = Path::new(field(executable, "launch_path")?);
    if !lowered_name(canonical)?.ends_with(".cmd") {
        return None;
    }
    // `%~dp0` is the directory the launcher was started from. A linked
    // launcher would look for its script somewhere else.
    let directory = canonical.parent()?;
    if plain_path(&launched.parent()?.canonicalize().ok()?)? != directory.to_str()?
        || lowered_name(launched)? != lowered_name(canonical)?
    {
        return None;
    }
    let bytes = small_file(canonical, MAX_LAUNCHER_BYTES)?;
    if Some(sha256_hex(&bytes).as_str()) != field(executable, "sha256") {
        return None;
    }
    let launcher = recognised(&bytes)?;
    let bundled_node = directory.join("node.exe");
    let interpreter = match bundled_node.try_exists() {
        Ok(true) => executable_identity(bundled_node.to_str()?, Some(""), launch_cwd),
        Ok(false) => executable_identity("node", search_path, launch_cwd),
        Err(_) => return None,
    }
    .ok()?;
    direct_program(&interpreter, "node")?;
    let script = launcher
        .prefers_global_prefix
        .then(|| global_prefix_script(directory, &launcher.script, launch_env))
        .flatten()
        .unwrap_or_else(|| directory.join(&launcher.script));
    let mut entrypoint = Map::new();
    entrypoint.insert("kind".into(), json!(LAUNCHER_KIND));
    entrypoint.insert("interpreter".into(), interpreter);
    entrypoint.insert("script".into(), script_identity(&script)?);
    Some(entrypoint)
}

fn entrypoint(
    identity: &Value,
    search_path: Option<&str>,
    launch_env: Option<&Value>,
) -> Option<Value> {
    let executable = identity.get("executable")?;
    let launch_cwd = Path::new(field(identity, "launch_cwd")?);
    if field(executable, "status") != Some("verified") {
        return None;
    }
    let fallback = crate::launch_identity_windows::environment_path(launch_env);
    let search_path = search_path.or(fallback.as_deref());
    let mut entrypoint = if field(executable, "file_format") == Some("native") {
        let name = lowered_name(Path::new(field(executable, "path")?))?;
        let stem = name.strip_suffix(".exe")?;
        if !NATIVE_MANAGERS.contains(&stem) {
            return None;
        }
        direct_program(executable, stem)?;
        let mut native = Map::new();
        native.insert("kind".into(), json!(NATIVE_KIND));
        native
    } else {
        launcher_entrypoint(executable, search_path, launch_env, launch_cwd)?
    };
    // NODE_OPTIONS can load code before the script. Anything that is not known
    // to be harmless leaves the launch unproven, as on Unix.
    let options = launch_binding(environment_value(launch_env, "NODE_OPTIONS")?)?;
    if !options.is_empty() {
        entrypoint.insert("environment_options".into(), json!(options));
    }
    entrypoint.insert("selector_sha256".into(), json!(launch_argv_digest(&[])));
    entrypoint.insert("status".into(), json!("verified"));
    Some(Value::Object(entrypoint))
}

/// Replace the unproven entrypoint of a package manager launch with a bound
/// one, when what it runs can be proved. Otherwise the identity is unchanged
/// and stays unusable for a saved approval.
pub(crate) fn bind(identity: &mut Value, search_path: Option<&str>, launch_env: Option<&Value>) {
    if let Some(bound) = entrypoint(identity, search_path, launch_env) {
        identity["entrypoint"] = bound;
    }
}

fn contains_nonce(value: &Value) -> bool {
    match value {
        Value::Object(map) => map
            .iter()
            .any(|(key, item)| key == "reuse_nonce" || contains_nonce(item)),
        Value::Array(items) => items.iter().any(contains_nonce),
        _ => false,
    }
}

/// Every file the launch reads is verified and nothing in it is unproven.
pub(crate) fn reusable(identity: &Value) -> bool {
    let verified = |value: Option<&Value>| {
        value.is_some_and(|value| {
            field(value, "status") == Some("verified")
                && field(value, "sha256").is_some_and(|digest| digest.len() == 64)
        })
    };
    let Some(entrypoint) = identity.get("entrypoint") else {
        return false;
    };
    let bound = match field(entrypoint, "kind") {
        Some(NATIVE_KIND) => true,
        Some(LAUNCHER_KIND) => {
            verified(entrypoint.get("interpreter")) && verified(entrypoint.get("script"))
        }
        _ => false,
    };
    bound
        && field(entrypoint, "status") == Some("verified")
        && verified(identity.get("executable"))
        && !contains_nonce(identity)
}

/// The recorded program is still the same unmodified file.
fn unchanged_program(identity: &Value) -> Option<String> {
    let path = field(identity, "path")?;
    let (current, _) =
        guard_runtime_windows_process::regular_file_id(Path::new(path), false).ok()?;
    let metadata = std::fs::metadata(path).ok()?;
    let number = |name: &str| identity.get(name).and_then(Value::as_u64);
    (Path::new(path).is_absolute()
        && Some(current.to_hex().as_str()) == field(identity, "file_id")
        && Some(metadata.file_size()) == number("size")
        && Some(metadata.last_write_time()) == number("modified_time"))
    .then(|| path.to_owned())
}

/// The command to start for a reusable identity. The files are looked at once
/// more here, right before the caller starts them.
pub(crate) fn launch_argv(identity: &Value, args: &[String]) -> Option<Vec<String>> {
    if !reusable(identity) || args.iter().any(|argument| argument.contains('\0')) {
        return None;
    }
    let entrypoint = identity.get("entrypoint")?;
    let program = unchanged_program(identity.get("executable")?)?;
    let mut argv = if field(entrypoint, "kind") == Some(LAUNCHER_KIND) {
        let script = entrypoint.get("script")?;
        let path = field(script, "path")?;
        if script_identity(Path::new(path)).as_ref() != Some(script) {
            return None;
        }
        vec![
            unchanged_program(entrypoint.get("interpreter")?)?,
            path.to_owned(),
        ]
    } else {
        vec![program]
    };
    argv.extend(args.iter().cloned());
    Some(argv)
}
