//! `contained_test_request`: the contained sink's read of the private request
//! snapshot a routed call hands it.
//!
//! The hook writes the snapshot (`hook_direct_contained_request` on Unix,
//! `codex_hook_bridge_contain_windows` on Windows) and pins its digest in the
//! rewritten command. The sink checks the private path, file shape, digest
//! and launch directory before claiming the snapshot. A caller who supplies
//! both the bytes and the digest can satisfy those checks. They do not
//! authenticate the issuer. Execution still requires fresh authorization.

use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(crate) const SCHEMA: &str = "guard-contained-test-request.v1";
const DIRECTORY_PREFIX: &str = "hol-guard-contained-test-";
const FILE_NAME: &str = "request.json";
const MAX_BYTES: usize = 1_048_576;
/// The argv of Guard's other sink, which the Windows hook adds to a snapshot
/// it hands to the runtime's sink. Only that sink reads it.
pub(crate) const OTHER_SINK: &str = "other_sink";
/// The command of Guard's other sink, after its own program.
pub(crate) const OTHER_SINK_COMMAND: [&str; 2] = ["guard", "execute-contained-test"];
const REFUSED: &str = "contained_run_authorization_failed";
const REFUSAL: &str = "Guard could not authorize this contained run.";

/// The native sink and callback transport share a single retry schedule.
/// A slow ask has already waited for readiness. Never retry a policy verdict.
pub(crate) const RETRIES: [Duration; 2] = [Duration::from_millis(750); 2];
const RETRY_WITHIN: Duration = Duration::from_secs(5);
const UNAVAILABLE: [&str; 4] = [
    "native_hook_render_unavailable",
    "native_hook_worker_exception",
    "native_hook_worker_unavailable",
    "native_pre_tool_unavailable",
];

const DIRECT_ANSWER_MS: u64 = 2500;

/// The scheduling channel carries only the projected receipt. A missing or
/// unavailable decision cannot stand in for a fresh allow.
pub(crate) fn callback_route(reply: &Value) -> Result<&'static str, String> {
    let receipt = reply["receipt"].as_object().ok_or(REFUSED)?;
    if receipt
        .get("reason_code")
        .and_then(Value::as_str)
        .is_some_and(|code| UNAVAILABLE.contains(&code))
    {
        return Ok("other");
    }
    Ok(guard_command::contained_expectation::route(receipt))
}

fn retry_outage(within: bool, unavailable: bool) -> bool {
    within && unavailable
}

// A host step can retry a missing response. A receipt requires an explicit
// outage and enough time left inside its original deadline.
#[cfg(any(unix, windows))]
pub(crate) fn receipt_retry(
    response: Option<&Map<String, Value>>,
    elapsed: Duration,
    remaining: Option<Duration>,
    delay: Duration,
) -> bool {
    if remaining.is_some_and(|left| left <= delay) {
        return false;
    }
    let unavailable = response.map_or(remaining.is_none(), |reply| {
        reply
            .get("reason_code")
            .and_then(Value::as_str)
            .is_some_and(|code| UNAVAILABLE.contains(&code))
    });
    retry_outage(elapsed <= RETRY_WITHIN, unavailable)
}

fn callback_window() -> Duration {
    RETRY_WITHIN + Duration::from_millis(DIRECT_ANSWER_MS) - RETRIES[0]
}

pub(crate) fn callback_retry(facts: &Value) -> bool {
    let Some(elapsed) = facts["elapsed"].as_f64() else {
        return false;
    };
    let unavailable = facts["reason_code"]
        .as_str()
        .is_some_and(|code| UNAVAILABLE.contains(&code));
    retry_outage(
        (0.0..=callback_window().as_secs_f64()).contains(&elapsed),
        unavailable,
    )
}

// The callback waits longer for the direct lane than the native sink.
// Project the explicit-outage rule for hosts without a live verifier.
fn callback_schedule() -> Value {
    let within = callback_window();
    let route = |in_time| {
        let yes = retry_outage(in_time, true);
        let no = retry_outage(in_time, false);
        if yes == no {
            json!(yes)
        } else {
            json!(["reason_code", UNAVAILABLE, yes, no])
        }
    };
    json!({
        "within_ms": within.as_millis(),
        "delays_ms": RETRIES.map(|delay| delay.as_millis()),
        "retry": ["$within", [true], route(true), route(false)],
    })
}

pub(crate) const RECEIPT_ONLY_FIELD: &str = "guard_containment_receipt_only";

// Select only the fields required for each resident operation. Nested
// harness decisions authorize helper checks only, never primary launches.
fn receipt_projection() -> Value {
    json!({
        "fields": ["decision","policy_action","reason_code","required_execution_profile","observe_mode"],
        "extra": {
            "check": [["object_marker", ["approval_resume"], "approval_resume"]],
            "route": [["copy", ["command_binding_digest"], "command_binding_digest"]],
            "evidence": [
                ["copy", ["command_binding_digest"], "command_binding_digest"],
                ["digest", ["reason"], "reason_sha256"]
            ],
            "verdict": [["copy", ["hookSpecificOutput","permissionDecision"], "permission_decision"]]
        },
        "verdict_roles": {"check": ["capability"], "route": [], "evidence": ["host", "windows_reader"]},
    })
}

pub(crate) fn authority_plan() -> Value {
    let unavailable: Map<String, Value> = UNAVAILABLE.into_iter().map(|code| {
        let message = format!("Guard's native policy runtime did not answer ({code}), so this command was not run. \
            Try it again; if it keeps failing, run `hol-guard repair`.");
        (code.to_owned(), Value::String(message))
    }).collect();
    json!({
        "runner_rechecks": guard_command::contained_expectation::runner_rechecks(),
        "capability_contexts": guard_command::contained_expectation::capability_contexts(),
        "receipt_only": RECEIPT_ONLY_FIELD,
        "sink_timeout_ms": 8000,
        // A Windows sink must give a running daemon time to restore its
        // exclusive acknowledgement before publishing a competing one.
        "lane_wait": {"nt": {"marker": "daemon-state.json", "wait_ms": 6000}},
        "schedule": callback_schedule(),
        "answer_ms": DIRECT_ANSWER_MS,
        "unavailable": unavailable,
        "failure": REFUSED,
        "refusal": REFUSAL,
        "verification": "Guard could not verify the contained execution receipt. Retry the command or run `hol-guard repair`.",
        "projection": receipt_projection(),
        "outcome": ["accept","reject","retry_wrapped"],
        "transitions": guard_command::contained_expectation::receipt_transitions(),
        "route": ["workspace","contained","plain","other"],
        "evidence": {
            "chain": ["reject","sandbox","boxed","worktree","publish"],
            "recheck": ["reject","changed","same"],
            "host": ["reject","allow"],
            "windows_reader": ["reject","allow"],
        },
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    path: PathBuf,
    sha256: String,
    workspace: PathBuf,
    /// Every restricted operation is sent the caller's search path; this
    /// one never resolves a program.
    #[serde(default, rename = "search_path")]
    _search_path: String,
}

/// The call the snapshot carries, or the refusal the sink reports.
pub(crate) fn evaluate(input: &Value) -> Value {
    answer(read(input, None))
}

/// The one-shot CLI is the only entry point that may claim a request.
/// Resident verification and inspection remain read-only.
pub(crate) fn consume(bytes: &[u8]) -> Result<Value, String> {
    let mut input = crate::strict_json::parse(bytes).map_err(|_| REFUSAL.to_owned())?;
    // The helper runs in its installation directory. The CLI captures its
    // own working directory independently of both the flag and the file.
    let Some(cwd) = input
        .as_object_mut()
        .and_then(|fields| fields.remove("launch_directory"))
        .as_ref()
        .and_then(resolved)
    else {
        return Ok(answer(None));
    };
    Ok(answer(read(&input, Some(&cwd))))
}

fn answer(payload: Option<Map<String, Value>>) -> Value {
    match payload {
        Some(payload) => json!({ "value": payload }),
        None => json!({
            "reason_code": REFUSED,
            "message": REFUSAL,
        }),
    }
}

/// A call, and the argv of Guard's other sink when its snapshot names one.
#[cfg(windows)]
pub(crate) type Claimed = (Map<String, Value>, Option<Vec<String>>);

/// The call in the snapshot at `path`, read once and removed, for the sink
/// that started in `launch_directory`, and Guard's other sink when the
/// snapshot names it.
#[cfg(windows)]
pub(crate) fn claim(path: &Path, sha256: &str, launch_directory: &Path) -> Option<Claimed> {
    if !valid_request_path(path, sha256) || !launch_directory.is_dir() {
        return None;
    }
    crate::codex_hook_bridge::contain::windows::with_snapshot(path, true, |raw| {
        let mut document = document(&raw, sha256)?;
        let other = match document.as_object_mut()?.remove(OTHER_SINK) {
            Some(named) => Some(other_sink(&named)?),
            None => None,
        };
        Some((checked_payload(document, launch_directory)?, other))
    })
}

/// The argv `named` gives for Guard's other sink: a program by its absolute
/// path, ending in that sink's own command. The hook names only what this reads.
pub(crate) fn other_sink(named: &Value) -> Option<Vec<String>> {
    let argv: Vec<String> = Vec::deserialize(named).ok()?;
    (argv.len() > OTHER_SINK_COMMAND.len()
        && Path::new(&argv[0]).is_absolute()
        && argv.ends_with(&OTHER_SINK_COMMAND.map(str::to_owned)))
    .then_some(argv)
}

/// Whether the command names a snapshot as its writer does.
pub(crate) fn valid_request_path(path: &Path, digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        && path.is_absolute()
        && path.file_name() == Some(OsStr::new(FILE_NAME))
        && path
            .parent()
            .and_then(Path::file_name)
            .and_then(OsStr::to_str)
            .is_some_and(|name| name.starts_with(DIRECTORY_PREFIX))
}

fn read(input: &Value, launch_directory: Option<&Path>) -> Option<Map<String, Value>> {
    let input = Input::deserialize(input).ok()?;
    if !valid_request_path(&input.path, &input.sha256) {
        return None;
    }
    if let Some(cwd) = launch_directory {
        if !cwd.is_dir() || input.workspace.canonicalize().ok()? != cwd {
            return None;
        }
        #[cfg(windows)]
        use crate::codex_hook_bridge::contain::windows::with_snapshot;
        #[cfg(unix)]
        use crate::hook_direct::contained::request::with_snapshot;
        #[cfg(any(unix, windows))]
        return with_snapshot(&input.path, true, |raw| decode(&raw, &input.sha256, cwd));
        #[cfg(not(any(unix, windows)))]
        return None;
    }
    let raw = read_snapshot(&input.path)?;
    decode(&raw, &input.sha256, &input.workspace.canonicalize().ok()?)
}

/// The snapshot's bytes, held to the digest the command pins and to the one
/// document the writer produces: the schema, the workspace the sink runs in,
/// and a shell call that names no other directory.
fn decode(raw: &[u8], sha256: &str, workspace: &Path) -> Option<Map<String, Value>> {
    checked_payload(document(raw, sha256)?, workspace)
}

/// The document in `raw`, held to the digest the command pins.
fn document(raw: &[u8], sha256: &str) -> Option<Value> {
    if raw.len() > MAX_BYTES || format!("{:x}", Sha256::digest(raw)) != sha256 {
        return None;
    }
    let text = std::str::from_utf8(raw).ok()?;
    // A repeated key would let two readers of one snapshot see two calls.
    guard_runtime_pyjson::parse_unique(text).ok()?;
    serde_json::from_str::<Value>(text).ok()
}

/// Both sinks check the same absolute paths against the resolved launch root.
/// Keep the original directory binding even if a path changes during the read.
pub(crate) fn checked_payload(document: Value, workspace: &Path) -> Option<Map<String, Value>> {
    let Value::Object(mut document) = document else {
        return None;
    };
    if document.len() != 3
        || document.get("schema").and_then(Value::as_str) != Some(SCHEMA)
        || resolved(document.get("workspace")?)? != workspace
    {
        return None;
    }
    let Value::Object(payload) = document.remove("payload")? else {
        return None;
    };
    if let Some(cwd) = payload.get("cwd") {
        if resolved(cwd)? != workspace {
            return None;
        }
    }
    let command = payload
        .get("tool_input")
        .and_then(Value::as_object)
        .and_then(|tool_input| tool_input.get("command"));
    if payload.get("hook_event_name").and_then(Value::as_str) != Some("PreToolUse")
        || payload.get("tool_name").and_then(Value::as_str) != Some("bash")
        || !command.is_some_and(Value::is_string)
    {
        return None;
    }
    Some(payload)
}

/// An absolute directory the snapshot names, resolved as it exists now.
fn resolved(value: &Value) -> Option<PathBuf> {
    let path = Path::new(value.as_str()?);
    if !path.is_absolute() {
        return None;
    }
    path.canonicalize().ok()
}

#[cfg(unix)]
fn read_snapshot(path: &Path) -> Option<Vec<u8>> {
    crate::hook_direct::contained::request::read_snapshot(path)
}

#[cfg(windows)]
fn read_snapshot(path: &Path) -> Option<Vec<u8>> {
    crate::codex_hook_bridge::contain::windows::read_snapshot(path)
}

#[cfg(not(any(unix, windows)))]
fn read_snapshot(_: &Path) -> Option<Vec<u8>> {
    None
}

#[cfg(all(test, unix))]
#[path = "contained_test_request_tests.rs"]
mod tests;
