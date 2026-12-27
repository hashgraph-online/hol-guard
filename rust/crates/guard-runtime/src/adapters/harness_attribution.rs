//! `runner_authority` kind `harness_attribution`: which harness started a
//! Guard process, for display and request identity. It replaces the Python
//! `guard/runtime/harness_attribution.py`.
//!
//! - `environment` answers the harness whose presence-only runtime markers
//!   appear in the caller's `env`.
//! - `parent` walks the caller's parent processes (`ppid` is the caller's own,
//!   which only it knows) and answers the nearest harness executable. Only
//!   executable names are read, never arguments or process environments, and
//!   the walk is bounded in depth and time. A failure leaves the origin unknown.
//! - `signed_parent` answers the same nearest harness only when the kernel
//!   reports that process's running image signed by that harness's publisher.
//!   A renamed or copied executable keeps its own signer, so it fails.
//! - `runtime_hook` answers the harness a hook runs as: Claude-compatible
//!   hooks that run inside Cursor are Cursor's.
//! - `origin_env` answers the variable that stamps a known harness onto a
//!   Guard-spawned child.
//!
//! Only `signed_parent` may select a policy; the other answers are display and
//! request identity.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use serde_json::{json, Map, Value};

use super::runner_authority_detector::args_object;
use super::runner_authority_op::{KindResult, ERR_INVALID};
use crate::cloud_request_text::py_strip;

pub(crate) const ORIGIN_HARNESS_ENV: &str = "HOL_GUARD_ORIGIN_HARNESS";
const PARENT_TIMEOUT: Duration = Duration::from_millis(500);
const PARENT_DEPTH: usize = 8;

const CURSOR_ENV_MARKERS: [&str; 5] = [
    "CURSOR_VERSION",
    "CURSOR_PROJECT_DIR",
    "CURSOR_TRACE_ID",
    "CURSOR_SESSION_ID",
    "CURSOR_TRANSCRIPT_PATH",
];
const ZCODE_ENV_MARKERS: [&str; 8] = [
    "ZCODE_BASE_URL",
    "ZCODE_APP_VERSION",
    "ZCODE_ENV",
    "ZCODE_RUNTIME_ENV",
    "ZCODE_PROCESS_LABEL",
    "ZCODE_RG_BINARY",
    "ZAI_OAUTH_ORIGIN",
    "ZAI_OAUTH_CLIENT_ID",
];
const ZCODE_BUNDLE_IDENTIFIER: &str = "dev.zcode.app";
/// Presence-only, non-secret markers each harness runtime injects into the
/// environment of the commands it runs, in the order that breaks a tie.
const CLAUDE_CODE_ENV_MARKERS: [&str; 2] = ["CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT"];
const FAMILIES: [(&[&str], &str); 7] = [
    (&CLAUDE_CODE_ENV_MARKERS, "claude-code"),
    (&CURSOR_ENV_MARKERS, "cursor"),
    (&["CODEX_SANDBOX", "CODEX_THREAD_ID"], "codex"),
    (&["GROK_AGENT", "GROK_SESSION_ID"], "grok"),
    (&["OPENCODE_CONFIG_CONTENT"], "opencode"),
    (&["DEVIN_PROJECT_DIR"], "devin"),
    (&["MUSE_SESSION_ID", "MUSE_THREAD_ID"], "muse"),
];
const ORIGIN_HARNESS_VALUES: [&str; 12] = [
    "claude-code",
    "codex",
    "copilot",
    "cursor",
    "gemini",
    "grok",
    "omp",
    "opencode",
    "pi",
    "zcode",
    "devin",
    "muse",
];
const PROCESS_HARNESSES: [(&str, &str); 13] = [
    ("codex", "codex"),
    ("claude", "claude-code"),
    ("cursor", "cursor"),
    ("cursor-agent", "cursor"),
    ("zcode", "zcode"),
    ("zcode-cli", "zcode"),
    ("grok", "grok"),
    ("pi", "pi"),
    ("omp", "omp"),
    ("opencode", "opencode"),
    ("devin", "devin"),
    ("muse", "muse"),
    ("muse-bin", "muse"),
];
const APP_PATH_MARKERS: [(&str, &str); 7] = [
    ("/codex.app/", "codex"),
    ("/cursor.app/", "cursor"),
    ("/grok.app/", "grok"),
    ("/claude.app/", "claude-code"),
    ("/opencode.app/", "opencode"),
    ("/zcode.app/", "zcode"),
    ("/devin.app/", "devin"),
];

type Env = BTreeMap<String, String>;

fn present(env: &Env, markers: &[&str]) -> bool {
    markers.iter().any(|key| {
        env.get(*key)
            .is_some_and(|value| !py_strip(value).is_empty())
    })
}

fn slug(text: &str) -> String {
    py_strip(text).to_lowercase().replace('_', "-")
}

/// The harness whose runtime markers appear in `env`, if any.
pub(crate) fn environment_harness(env: &Env) -> Option<&'static str> {
    if let Some(origin) = env.get(ORIGIN_HARNESS_ENV) {
        let origin = slug(origin);
        if let Some(known) = ORIGIN_HARNESS_VALUES.iter().find(|known| **known == origin) {
            return Some(known);
        }
    }
    if present(env, &ZCODE_ENV_MARKERS)
        || env
            .get("__CFBundleIdentifier")
            .is_some_and(|bundle| py_strip(bundle) == ZCODE_BUNDLE_IDENTIFIER)
    {
        return Some("zcode");
    }
    FAMILIES
        .iter()
        .find(|(markers, _)| present(env, markers))
        .map(|(_, harness)| *harness)
}

/// Hook callers report presence only.
pub(crate) fn hook_markers() -> Vec<&'static str> {
    CLAUDE_CODE_ENV_MARKERS
        .into_iter()
        .chain(CURSOR_ENV_MARKERS)
        .collect()
}

const COMPATIBLE_REQUESTS: [&str; 2] = ["claude", "claude-code"];

fn hook_override(requested: &str, env: &Env) -> Option<&'static str> {
    (COMPATIBLE_REQUESTS.contains(&requested)
        && present(env, &CURSOR_ENV_MARKERS)
        && !present(env, &CLAUDE_CODE_ENV_MARKERS))
    .then_some("cursor")
}

/// Older readers omit attribution. Resolve their marker facts without
/// starting another runtime after the input budget may already have expired.
pub(crate) fn hook_attribution_plan() -> Value {
    let mut fields = vec![("requested", json!(COMPATIBLE_REQUESTS))];
    fields.extend(hook_markers().into_iter().map(|key| (key, json!(["1"]))));
    crate::resident_hook_handoff::project_routes(&fields, &mut json!({}), |facts| {
        let env = hook_markers()
            .into_iter()
            .filter_map(|key| Some((key.to_owned(), facts[key].as_str()?.to_owned())))
            .collect();
        hook_override(facts["requested"].as_str().unwrap_or_default(), &env).unwrap_or("")
    })
}

/// The harness a hook invocation runs as. Claude Code's own markers win, so a
/// Claude session started from a Cursor terminal, which inherits Cursor's
/// variables, stays Claude.
pub(crate) fn runtime_hook_harness<'a>(requested: &'a str, env: &Env) -> &'a str {
    hook_override(&slug(requested), env).unwrap_or(requested)
}

fn origin_env(harness: &str) -> Value {
    let slug = slug(harness);
    if ORIGIN_HARNESS_VALUES.contains(&slug.as_str()) {
        json!({ (ORIGIN_HARNESS_ENV): slug })
    } else {
        json!({})
    }
}

/// The last real component of a path, as `PurePath(path).name` reads it.
fn file_name(path: &str) -> &str {
    path.rsplit('/')
        .find(|part| !part.is_empty() && *part != ".")
        .unwrap_or("")
}

fn harness_from_executable(path: &str) -> Option<&'static str> {
    let lower = file_name(path).to_lowercase();
    let name = lower.strip_suffix(".exe").unwrap_or(&lower);
    if let Some((_, harness)) = PROCESS_HARNESSES
        .iter()
        .find(|(process, _)| *process == name)
    {
        return Some(harness);
    }
    let posix = path.replace('\\', "/").to_lowercase();
    APP_PATH_MARKERS
        .iter()
        .find(|(marker, _)| posix.contains(marker))
        .map(|(_, harness)| *harness)
}

/// One `pid ppid comm` row; the executable keeps its inner spacing.
fn row(line: &str) -> Option<(i64, (i64, &str))> {
    let line = py_strip(line);
    let (process, rest) = line.split_once(char::is_whitespace)?;
    let rest = rest.trim_start();
    let (parent, executable) = rest.split_once(char::is_whitespace)?;
    Some((
        process.parse().ok()?,
        (parent.parse().ok()?, executable.trim_start()),
    ))
}

/// The nearest harness executable among the ancestors of `ppid` in a
/// `pid ppid comm` table.
fn parent_harness(table: &str, ppid: i64) -> Option<&'static str> {
    parent_harness_process(table, ppid).map(|(harness, _)| harness)
}

/// The nearest harness executable among the ancestors of `ppid`, with the
/// process id it runs as.
fn parent_harness_process(table: &str, ppid: i64) -> Option<(&'static str, i64)> {
    let parents: HashMap<i64, (i64, &str)> = table.lines().filter_map(row).collect();
    let mut pid = ppid;
    let mut seen = HashSet::new();
    for _ in 0..PARENT_DEPTH {
        if pid <= 1 || seen.contains(&pid) || !parents.contains_key(&pid) {
            break;
        }
        seen.insert(pid);
        let (parent, executable) = parents[&pid];
        if let Some(harness) = harness_from_executable(executable) {
            return Some((harness, pid));
        }
        pid = parent;
    }
    None
}

fn parent(ppid: i64) -> Option<&'static str> {
    let table = crate::posix_processes::parent_table(PARENT_TIMEOUT)?;
    parent_harness(&table, ppid)
}

/// Programs that may stand between a harness and the package command it runs
/// in a signed walk: shells and plain wrappers that run their argument, such
/// as the `sandbox-exec` Codex puts around a sandboxed command. Any
/// other process, such as another agent started by the harness, ends the walk
/// without an answer. Names are only candidates; the running image must be
/// independently verified as an Apple system program.
const SIGNED_WALK_PASSTHROUGH: [&str; 13] = [
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "env",
    "timeout",
    "gtimeout",
    "nice",
    "nohup",
    "time",
    "sandbox-exec",
];

/// At most this many leading ancestors run Guard's own launcher image.
/// A source install's interpreter is not that image: a worker can use the
/// same interpreter, and the command line it chooses is not proof of the shim.
const SHIM_PROCESSES: usize = 2;

/// Whether `executable` is Guard's bundled launcher, not a shared interpreter.
fn guard_launcher(executable: &str) -> bool {
    let name = file_name(executable).trim_start_matches('-');
    let lower = name.to_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    stem == "hol-guard"
}

/// The harness that ran package command `pid`, answered only when its running
/// image is the harness's own signed executable. See `harness_signer`.
fn signed_parent(pid: i64, ppid: i64) -> Option<&'static str> {
    let table = crate::posix_processes::parent_table(PARENT_TIMEOUT)?;
    let (harness, harness_pid) = signed_parent_harness(
        &table,
        pid,
        ppid,
        crate::harness_signer::signed_by_publisher,
        guard_contained_process::process_signer::process_apple_system_program,
    )?;
    // The signature lookup goes by process id. Read the table again so a
    // harness that exited, and whose id was reused, is not trusted: a new
    // process can never become an ancestor of one that already runs.
    let table = crate::posix_processes::parent_table(PARENT_TIMEOUT)?;
    (signed_walk(
        &table,
        pid,
        ppid,
        guard_contained_process::process_signer::process_apple_system_program,
    ) == Some((harness, harness_pid)))
    .then_some(harness)
}

/// The harness found by `signed_walk` when `signed` vouches for its process.
fn signed_parent_harness(
    table: &str,
    pid: i64,
    ppid: i64,
    signed: impl Fn(&str, i64) -> bool,
    trusted_passthrough: impl Fn(i64, &str) -> bool,
) -> Option<(&'static str, i64)> {
    let (harness, harness_pid) = signed_walk(table, pid, ppid, trusted_passthrough)?;
    signed(harness, harness_pid).then_some((harness, harness_pid))
}

/// The harness that ran package command `pid` (whose parent is `ppid`), with
/// the process id it runs as. Leading ancestors that run Guard's launcher
/// image, at most `SHIM_PROCESSES` of them, are the package shim and are
/// skipped. After them, only `SIGNED_WALK_PASSTHROUGH` programs may stand
/// before the harness.
fn signed_walk(
    table: &str,
    pid: i64,
    ppid: i64,
    trusted_passthrough: impl Fn(i64, &str) -> bool,
) -> Option<(&'static str, i64)> {
    let parents: HashMap<i64, (i64, &str)> = table.lines().filter_map(row).collect();
    // `ppid` was captured before this table. A row that names another parent
    // is a reused process id, and that walk has no harness.
    let (own_parent, own) = parents.get(&pid).copied()?;
    if own_parent != ppid {
        return None;
    }
    let mut current = ppid;
    let mut seen = HashSet::new();
    let mut shim_left = SHIM_PROCESSES;
    for _ in 0..PARENT_DEPTH {
        if current <= 1 || !seen.insert(current) {
            return None;
        }
        let (parent, executable) = *parents.get(&current)?;
        if shim_left > 0 && executable == own && guard_launcher(executable) {
            shim_left -= 1;
            current = parent;
            continue;
        }
        shim_left = 0;
        if let Some(harness) = harness_from_executable(executable) {
            return Some((harness, current));
        }
        let name = file_name(executable).trim_start_matches('-');
        if !SIGNED_WALK_PASSTHROUGH.contains(&name) || !trusted_passthrough(current, name) {
            return None;
        }
        current = parent;
    }
    None
}

fn env_field(args: &Map<String, Value>) -> Result<Env, &'static str> {
    args.get("env")
        .and_then(Value::as_object)
        .ok_or(ERR_INVALID)?
        .iter()
        .map(|(key, value)| Ok((key.clone(), value.as_str().ok_or(ERR_INVALID)?.to_owned())))
        .collect()
}

fn ppid_field(args: &Map<String, Value>) -> Result<i64, &'static str> {
    args.get("ppid").and_then(Value::as_i64).ok_or(ERR_INVALID)
}

fn text_field<'a>(args: &'a Map<String, Value>, key: &str) -> Result<&'a str, &'static str> {
    args.get(key).and_then(Value::as_str).ok_or(ERR_INVALID)
}

pub(crate) fn dispatch(args: &Value) -> KindResult {
    let args = args_object(args)?;
    match text_field(args, "op")? {
        "environment" => Ok(json!({ "harness": environment_harness(&env_field(args)?) })),
        "parent" => Ok(json!({ "harness": parent(ppid_field(args)?) })),
        "signed_parent" => {
            let pid = args.get("pid").and_then(Value::as_i64).ok_or(ERR_INVALID)?;
            Ok(json!({ "harness": signed_parent(pid, ppid_field(args)?) }))
        }
        "runtime_hook" => {
            let requested = text_field(args, "requested")?;
            Ok(json!({ "harness": runtime_hook_harness(requested, &env_field(args)?) }))
        }
        "origin_env" => Ok(json!({ "env": origin_env(text_field(args, "harness")?) })),
        _ => Err(ERR_INVALID),
    }
}

#[cfg(test)]
#[path = "harness_attribution_tests.rs"]
mod tests;
