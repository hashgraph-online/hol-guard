//! `hook-exit-code --stdin`: the process exit status a harness expects for a
//! resolved policy action, the retired Python `native_hook_verdict_exit_code`.
//!
//! The table is `hook_decision_directive::exit_code`; this op adds the two
//! facts that table leaves to its caller. An action outside the lattice is
//! normalized to the review tier, so a malformed value never reads as allow.
//! Grok exits 2 on a blocking verdict unless the Guard home records protection
//! as off. Older callers can supply the already resolved `recording_only`
//! value. The answer is `{"exit_code": n}`.

use std::io::Read;
use std::path::{Path, PathBuf};

use guard_contracts::{normalize_guard_action, GuardAction};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::hook_decision_directive::{exit_code, is_blocking};
use crate::managed_policy_load::ManagedPolicySource;

pub(crate) const GUARD_HOME_FEATURE: &str = "native-hook-exit-code-guard-home-v1";
const MAX_REQUEST_BYTES: u64 = 16 * 1024;
const BLOCK: i32 = 2;

pub(crate) fn is_command(command: &str) -> bool {
    command == "hook-exit-code"
}

#[derive(Deserialize)]
struct Request {
    harness: String,
    #[serde(default)]
    policy_action: Value,
    #[serde(default)]
    event_name: Option<String>,
    #[serde(default)]
    recording_only: bool,
    #[serde(default)]
    guard_home: Option<PathBuf>,
}

fn grok_recording_only(guard_home: &Path, source: &ManagedPolicySource) -> bool {
    !guard_home.as_os_str().is_empty()
        && crate::guard_config_load::effective_config(guard_home, None, source).is_ok_and(
            |config| config["protection_posture"] == "watch" || config["mode"] == "observe",
        )
}

/// The exit status for `harness` after `action`, on `event_name`.
pub(crate) fn status(
    harness: &str,
    action: GuardAction,
    event_name: Option<&str>,
    recording_only: bool,
) -> i32 {
    if harness == "grok" {
        return if is_blocking(action) && !recording_only {
            BLOCK
        } else {
            0
        };
    }
    let event = event_name.unwrap_or(if harness == "zcode" { "PreToolUse" } else { "" });
    // Only grok has no row; every other harness answers.
    exit_code(harness, action, event).unwrap_or(BLOCK)
}

pub(crate) fn run_command(reader: impl Read) -> Result<Vec<u8>, String> {
    run_with_policy_source(reader, ManagedPolicySource::native)
}

fn run_with_policy_source(
    reader: impl Read,
    policy_source: impl FnOnce() -> ManagedPolicySource,
) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "hook_exit_code_request_unreadable".to_owned())?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err("hook_exit_code_request_too_large".to_owned());
    }
    let request: Request =
        serde_json::from_slice(&bytes).map_err(|_| "hook_exit_code_request_invalid".to_owned())?;
    let action = normalize_guard_action(&request.policy_action, GuardAction::Review);
    let recording_only = match (request.harness.as_str(), request.guard_home.as_deref()) {
        ("grok", Some(guard_home)) if is_blocking(action) => {
            grok_recording_only(guard_home, &policy_source())
        }
        _ => request.recording_only,
    };
    let code = status(
        &request.harness,
        action,
        request.event_name.as_deref(),
        recording_only,
    );
    serde_json::to_vec(&json!({"exit_code": code}))
        .map_err(|_| "hook_exit_code_response_encode_failed".to_owned())
}

#[cfg(test)]
#[path = "hook_exit_code_op_tests.rs"]
mod tests;
