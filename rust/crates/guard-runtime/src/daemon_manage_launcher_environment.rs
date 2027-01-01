//! The detached daemon's environment for source and frozen launchers.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;
use serde_json::json;

use super::host::{self, Caller};
use crate::grok_executable_paths::strip_verbatim;

const DESKTOP_KEYS: &[&str] = &[
    "HOL_GUARD_DESKTOP",
    "HOL_GUARD_DESKTOP_RUNTIME_OWNER",
    "HOL_GUARD_DESKTOP_VERSION",
];
const INHERITED_KEYS: &[&str] = &[
    "APPDATA",
    "COMSPEC",
    "GUARD_DAEMON_IDLE_TIMEOUT_SECONDS",
    "HOME",
    // The resident this daemon starts picks the contained launcher.
    guard_command::contained_entry::RUNTIME_SINK_SWITCH,
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LOCALAPPDATA",
    "LOGNAME",
    "PATH",
    "PATHEXT",
    "SHELL",
    "SYSTEMDRIVE",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "TZ",
    "USER",
    "USERNAME",
    "USERPROFILE",
    "WINDIR",
];
const COMPILER_KEYS: &[&str] = &[
    "HOL_GUARD_NATIVE_SOURCE_COMPILER",
    "HOL_GUARD_NATIVE_TEST_SOURCE_COMPILER",
];
/// Where a system-wide Rust installation lives. The daemon plans contained
/// Cargo builds and needs them to find a toolchain installed outside HOME
/// (the official Rust images set both). They name directories only, and the
/// sandbox holds each to its own ownership checks before granting it
/// read-only, so only absolute values pass.
const TOOLCHAIN_HOME_KEYS: &[&str] = &["CARGO_HOME", "RUSTUP_HOME"];
const NATIVE_BINARY: &str = "HOL_GUARD_NATIVE_BINARY";
const IDLE_TIMEOUT: &str = "GUARD_DAEMON_IDLE_TIMEOUT_SECONDS";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Facts {
    frozen_launcher: bool,
    idle_guard_home: Option<String>,
    native_mode: String,
    inherited: BTreeMap<String, String>,
}

pub(super) fn resolve<'a>(
    request: &'a super::Request,
    caller: &Caller,
) -> Result<Cow<'a, BTreeMap<String, String>>, String> {
    let Some(facts) = &request.launcher_environment else {
        return Ok(Cow::Borrowed(&request.launcher_env));
    };
    let home = trusted_home(Path::new(
        request.home_dir.as_deref().ok_or_else(super::invalid)?,
    ))?;
    let managed = if let Some(guard_home) = &facts.idle_guard_home {
        let verdict = host::lifecycle(
            caller,
            json!({"check": "ephemeral_home", "guard_home": guard_home}),
        )
        .ok_or_else(super::invalid)?;
        !verdict["ephemeral"].as_bool().ok_or_else(super::invalid)?
    } else {
        false
    };
    Ok(Cow::Owned(build(facts, &home, host::nt(), managed)))
}

fn trusted_home(home: &Path) -> Result<String, String> {
    if !home.is_absolute() {
        return Err("Guard daemon requires an absolute user home directory.".to_owned());
    }
    let resolved = home
        .canonicalize()
        .map(strip_verbatim)
        .map_err(|_| "Guard daemon requires an available user home directory.".to_owned())?;
    if !resolved.is_dir() {
        return Err("Guard daemon requires a directory-valued user home.".to_owned());
    }
    resolved
        .into_os_string()
        .into_string()
        .map_err(|_| super::invalid())
}

fn build(request: &Facts, home: &str, windows: bool, managed: bool) -> BTreeMap<String, String> {
    let inherited = &request.inherited;
    let mut env: BTreeMap<String, String> = inherited
        .iter()
        .filter(|(key, _)| {
            INHERITED_KEYS
                .iter()
                .chain(DESKTOP_KEYS)
                .any(|allowed| key.eq_ignore_ascii_case(allowed))
        })
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    env.insert("HOME".to_owned(), home.to_owned());
    for key in [
        "PYTHONNOUSERSITE",
        "PYTHONSAFEPATH",
        "HOL_GUARD_SHIM_TOOL_DIRS",
    ] {
        env.insert(key.to_owned(), "1".to_owned());
    }
    if request.frozen_launcher {
        env.insert("PYINSTALLER_RESET_ENVIRONMENT".to_owned(), "1".to_owned());
        for key in DESKTOP_KEYS {
            if inherited.get(*key).is_some_and(|value| value.is_empty()) {
                env.remove(*key);
            }
        }
    } else {
        for key in DESKTOP_KEYS {
            env.remove(*key);
        }
    }
    if windows {
        env.insert("USERPROFILE".to_owned(), home.to_owned());
    }
    if managed {
        env.insert(IDLE_TIMEOUT.to_owned(), "0".to_owned());
    }
    let absolute_value = |key: &str| {
        inherited
            .get(key)
            .filter(|value| Path::new(value).is_absolute())
    };
    if matches!(request.native_mode.as_str(), "shadow" | "force") {
        if let Some(binary) = absolute_value(NATIVE_BINARY) {
            env.insert("HOL_GUARD_NATIVE".to_owned(), request.native_mode.clone());
            env.insert(NATIVE_BINARY.to_owned(), binary.clone());
        }
    }
    for &key in COMPILER_KEYS.iter().chain(TOOLCHAIN_HOME_KEYS) {
        if let Some(value) = absolute_value(key) {
            env.insert(key.to_owned(), value.clone());
        }
    }
    env
}

#[cfg(test)]
#[path = "daemon_manage_launcher_environment_tests.rs"]
mod tests;
