//! Final native-sink observations, not a permission or an admission receipt.
//! The resident still captures code, checks current policy, and claims consent.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use guard_contained_process::{Isolation, PinnedCommand};
use guard_contracts::{
    GuardExecutionEnvironmentV1, NativeBashCaptureV1, MAX_EXECUTION_ENVIRONMENT_NAMES,
    MAX_EXECUTION_ENVIRONMENT_NAME_BYTES, MAX_EXECUTION_ENVIRONMENT_PATH_BYTES,
    NATIVE_BASH_SELECTED_ENVIRONMENT_NAMES,
};

/// Called in the native sink process started by the actual host tool, never
/// in the long-lived resident as a substitute for the host's environment.
pub(crate) fn observe_current(
    intended: &NativeBashCaptureV1,
    deadline: Instant,
    cancel: &AtomicBool,
) -> io::Result<NativeBashCaptureV1> {
    let cwd = std::env::current_dir()?.canonicalize()?;
    let mut observed = restamp(intended, &cwd, std::env::vars_os())?;
    observed.file_creation_mask = Some(creation_mask(&cwd, deadline, cancel)?);
    Ok(observed)
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "bash_host_observation_unavailable",
    )
}

fn restamp(
    intended: &NativeBashCaptureV1,
    cwd: &Path,
    environment: impl IntoIterator<Item = (OsString, OsString)>,
) -> io::Result<NativeBashCaptureV1> {
    let mut names = Vec::new();
    let mut selected = BTreeMap::new();
    let mut context = BTreeMap::new();
    let mut node_options_inert = false;
    let mut cargo_home = None;
    let mut appdata = None;
    let mut git_config = BTreeMap::new();
    for (name, value) in environment {
        let name = name.into_string().map_err(|_| invalid())?;
        if name.is_empty()
            || name.len() > MAX_EXECUTION_ENVIRONMENT_NAME_BYTES
            || name.chars().any(char::is_control)
            || names.len() >= MAX_EXECUTION_ENVIRONMENT_NAMES
        {
            return Err(invalid());
        }
        if names.contains(&name) {
            return Err(invalid());
        }
        names.push(name.clone());
        if name == "NODE_OPTIONS" {
            // Only the verdict leaves this process, never the value.
            node_options_inert = value
                .to_str()
                .is_some_and(guard_contracts::node_options_inert);
        }
        if name == "CARGO_HOME" {
            // Kept only long enough to compare with HOME below; the value
            // itself never leaves this process either.
            cargo_home = value.to_str().map(str::to_owned);
        }
        if name == "APPDATA" {
            // Compared with HOME below like CARGO_HOME; never sent on.
            appdata = value.to_str().map(str::to_owned);
        }
        if guard_contracts::git_config_count_entry(&name)
            && git_config.len() <= 2 * guard_contracts::MAX_INERT_GIT_CONFIG_ENVIRONMENT_ENTRIES
        {
            // Kept only to judge the entries below; never sent on.
            if let Some(value) = value.to_str() {
                git_config.insert(name.clone(), value.to_owned());
            }
        }
        if NATIVE_BASH_SELECTED_ENVIRONMENT_NAMES.contains(&name.as_str())
            || matches!(name.as_str(), "HOME" | "PATH")
        {
            let value = value.into_string().map_err(|_| invalid())?;
            if value.len() > MAX_EXECUTION_ENVIRONMENT_PATH_BYTES || value.contains('\0') {
                return Err(invalid());
            }
            if NATIVE_BASH_SELECTED_ENVIRONMENT_NAMES.contains(&name.as_str()) {
                selected.insert(name.clone(), value.clone());
            }
            context.insert(name, value);
        }
    }
    names.sort();
    let home = context.get("HOME").ok_or_else(invalid)?;
    if !Path::new(home).is_absolute() || !Path::new(home).is_dir() {
        return Err(invalid());
    }
    let mut observed = intended.clone();
    observed.cwd = cwd.to_str().ok_or_else(invalid)?.into();
    observed.home_dir = home.clone();
    observed.environment = selected;
    observed.file_creation_mask = None; // A previous hook's value cannot survive restamping.
    let cargo_home_default =
        guard_contracts::cargo_home_default(Some(home.as_str()), cargo_home.as_deref());
    let appdata_default = guard_contracts::appdata_default(Some(home.as_str()), appdata.as_deref());
    let git_config_environment_inert = guard_contracts::git_config_environment_inert(|name| {
        git_config.get(name).map(String::as_str)
    });
    let mut material = b"hol.guard.bash.final-environment.v1\0".to_vec();
    material.extend(serde_json::to_vec(&(&names, &context)).map_err(|_| invalid())?);
    if node_options_inert {
        // A switch to a preloading value must not reuse an inert decision.
        material.extend(b"\0node_options_inert");
    }
    if cargo_home_default {
        // A switch to a relocated Cargo configuration must not reuse a
        // decision taken while the file was where Cargo reads it anyway.
        material.extend(b"\0cargo_home_default");
    }
    if appdata_default {
        // A switch to a relocated profile folder must not reuse a decision
        // taken while the go settings file was where the proof read it.
        material.extend(b"\0appdata_default");
    }
    if git_config_environment_inert {
        // Different `GIT_CONFIG_COUNT` entries must not reuse a decision taken
        // while they only changed how Git quotes paths.
        material.extend(b"\0git_config_environment_inert");
    }
    observed.execution_environment = GuardExecutionEnvironmentV1 {
        path: context.get("PATH").cloned().unwrap_or_default(),
        home: Some(home.clone()),
        environment_names: names,
        environment_digest: guard_policy_snapshot::digest_bytes(&material),
        node_options_inert,
        cargo_home_default,
        appdata_default,
        git_config_environment_inert,
        ..GuardExecutionEnvironmentV1::unavailable()
    };
    if !observed.execution_environment.has_valid_shape() {
        return Err(invalid());
    }
    Ok(observed)
}

/// A short-lived, readonly system shell inherits the sink's real mask. Reading
/// it there avoids changing the mask of either the sink or resident process.
fn creation_mask(cwd: &Path, deadline: Instant, cancel: &AtomicBool) -> io::Result<u32> {
    let command = PinnedCommand::new(
        Path::new("/bin/sh"),
        &[OsStr::new("-c"), OsStr::new("umask")],
        cwd,
        &[],
    )?;
    if !command.has_readonly_system_image()? {
        return Err(invalid());
    }
    let result = command.capture(&[], 64, deadline, cancel, Isolation::default())?;
    if result.exit_code != Some(0)
        || !result.stderr.is_empty()
        || result.output_limited
        || result.timed_out
        || result.cancelled
    {
        return Err(invalid());
    }
    parse_mask(&result.stdout)
}

fn parse_mask(bytes: &[u8]) -> io::Result<u32> {
    let digits = bytes.strip_suffix(b"\n").ok_or_else(invalid)?;
    if !(3..=4).contains(&digits.len()) || !digits.iter().all(|byte| (b'0'..=b'7').contains(byte)) {
        return Err(invalid());
    }
    let text = std::str::from_utf8(digits).map_err(|_| invalid())?;
    let mask = u32::from_str_radix(text, 8).map_err(|_| invalid())?;
    if mask > 0o777 {
        return Err(invalid());
    }
    Ok(mask)
}

#[cfg(test)]
#[path = "bash_host_tests.rs"]
mod tests;
