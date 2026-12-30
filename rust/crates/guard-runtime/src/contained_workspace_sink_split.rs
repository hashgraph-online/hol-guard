//! Receipts for chains that run part of the command outside the sandbox.
//!
//! The command crate splits two shapes around a step Guard runs directly: the
//! Git steps that follow contained checks, and a `git worktree add` whose
//! checkout the checks then run in. The sink runs the first itself: the
//! checks contained, then the Git steps on the host once the resident proves
//! them again. The second runs the add on the host first (`worktree`).

use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use super::*;
use crate::contained_test_request::{RETRIES, RETRY_WITHIN, UNAVAILABLE};

#[cfg(test)]
pub(crate) use guard_command::pretool::CONTAINED_PUBLISH_REASON as PUBLISH_REASON;
const STEPS_UNPROVEN: &str =
    "Guard could not prove the Git steps again after the checks ran; they did not run.";
/// The variables that would point a host Git at another repository than the
/// one its directory holds.
const GIT_LOCATION: [&str; 7] = [
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_DIR",
    "GIT_INDEX_FILE",
    "GIT_NAMESPACE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_WORK_TREE",
];

#[cfg(test)]
use crate::workspace_command_binding::checks;

/// Run the Git steps after the contained checks, once the resident proves
/// them again on their own: the checks may have changed the repository, so
/// the verdict taken before they ran is not trusted for the steps. They run
/// outside the sandbox because a push needs the network and the user's own
/// credentials.
pub(super) fn run_publish_steps(
    payload: &Map<String, Value>,
    suffix: &str,
    workspace: &Path,
    authority: &Authority<'_>,
    signals: &process::Signals,
) -> Outcome<i32> {
    let mut tool_input = payload
        .get("tool_input")
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| Failure::invalid("Invalid workspace sandbox request."))?;
    tool_input.insert("command".to_owned(), Value::String(suffix.to_owned()));
    let mut asked = payload.clone();
    asked.insert("tool_input".to_owned(), Value::Object(tool_input));
    let answer = authority.authorize_host_step(&asked);
    if !answer.as_ref().is_some_and(proven) {
        return Err(Failure::invalid(STEPS_UNPROVEN));
    }
    run_on_host(suffix, "The Git steps", workspace, &[], signals)
}

/// Whether the resident's answer lets a command run as it stands: an
/// outright allow, or the silent warning an installed `warn` default puts
/// over an action the native evaluator proved safe. Guard ships with
/// `default_action = "warn"`, so on a default install every proven-safe
/// action answers with that warning; it runs on the host without a word to
/// the agent, and must not stop the same action inside a sandbox. Any other
/// warning, an observed answer, or a stronger floor still refuses.
pub(super) fn proven(response: &Map<String, Value>) -> bool {
    let text = |name: &str| response.get(name).and_then(Value::as_str);
    let plain = match text("policy_action") {
        Some("allow") => true,
        Some("warn") => text("reason_code") == Some("native_policy_warning"),
        _ => false,
    };
    allows(response) && plain && response.get("observe_mode") != Some(&Value::Bool(true))
}

/// Whether the answer's verdict is allow. A Claude Code answer states a
/// deny at the top level but an allow only as the hook's
/// `permissionDecision`, so the nested verdict counts when no top-level one
/// is given; a top-level verdict, when present, must itself be an allow.
fn allows(response: &Map<String, Value>) -> bool {
    match response.get("decision") {
        Some(decision) => decision.as_str() == Some("allow"),
        None => {
            response
                .get("hookSpecificOutput")
                .and_then(|output| output.get("permissionDecision"))
                .and_then(Value::as_str)
                == Some("allow")
        }
    }
}

/// Run `script` on the host from `workspace`, with a search path that
/// leaves out `workspace` and every `excluded` directory: either could hold
/// a `git` or `gh` the contained work or a new checkout planted. `label`
/// names the step when it fails.
pub(super) fn run_on_host(
    script: &str,
    label: &str,
    workspace: &Path,
    excluded: &[&Path],
    signals: &process::Signals,
) -> Outcome<i32> {
    let search_path = std::env::var_os("PATH").unwrap_or_default();
    let mut roots = vec![workspace];
    roots.extend_from_slice(excluded);
    run_host(
        script,
        label,
        &outside_search_path(&search_path, &roots),
        workspace,
        signals,
        RUN_TIMEOUT_SECONDS,
    )
}

pub(super) enum RetryScope {
    // No answer can mean a refused daemon challenge. Only retry an
    // explicit outage, and share the original budget across attempts.
    Receipt(Instant),
    // Host steps already retry a missing response after contained checks.
    HostStep,
}

impl Authority<'_> {
    pub(super) fn authorize_host_step(
        &self,
        payload: &Map<String, Value>,
    ) -> Option<Map<String, Value>> {
        let _timer = clock::start(Stage::Decision);
        settle_receipt(
            || self.ask_and_record(payload, Instant::now() + AUTHORIZE_BUDGET),
            std::thread::sleep,
            RetryScope::HostStep,
        )
    }
}

pub(super) fn settle_receipt(
    mut authorize: impl FnMut() -> Option<Map<String, Value>>,
    pause: impl Fn(Duration),
    scope: RetryScope,
) -> Option<Map<String, Value>> {
    let mut started = Instant::now();
    let mut response = authorize();
    for delay in RETRIES {
        let unavailable =
            response
                .as_ref()
                .map_or(matches!(scope, RetryScope::HostStep), |response| {
                    response
                        .get("reason_code")
                        .and_then(Value::as_str)
                        .is_some_and(|code| UNAVAILABLE.contains(&code))
                });
        if !unavailable || started.elapsed() > RETRY_WITHIN {
            break;
        }
        if matches!(scope, RetryScope::Receipt(end) if end.saturating_duration_since(Instant::now()) <= delay)
        {
            break;
        }
        pause(delay);
        started = Instant::now();
        response = authorize();
    }
    response
}

/// Run `script` with the box's shell on the host, in `cwd`, in its own session:
/// without the variables that name another Git repository, with `search_path` as `PATH`, and with
/// the sink's own output. Its exit code.
fn run_host(
    script: &str,
    label: &str,
    search_path: &OsStr,
    cwd: &Path,
    signals: &process::Signals,
    timeout_seconds: u64,
) -> Outcome<i32> {
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    let launcher = super::launcher::path().map_err(|error| host_not_started(label, &error))?;
    let mut command = Command::new(launcher);
    command.args([LAUNCH_COMMAND, process::HOST_STEP]);
    run_launched(
        command,
        script,
        label,
        search_path,
        cwd,
        signals,
        timeout_seconds,
    )
}

/// `run_host` through `launcher`, which runs the arguments it is given.
fn run_launched(
    mut launcher: Command,
    script: &str,
    label: &str,
    search_path: &OsStr,
    cwd: &Path,
    signals: &process::Signals,
    timeout_seconds: u64,
) -> Outcome<i32> {
    let shell = guard_command::restricted_pytest::workspace_shell_argv(script)
        .ok_or_else(|| host_not_started(label, &std::io::ErrorKind::NotFound.into()))?;
    launcher
        .args(shell)
        .env("PATH", search_path)
        .current_dir(cwd)
        .stdin(Stdio::null());
    for name in GIT_LOCATION {
        launcher.env_remove(name);
    }
    for (name, _) in std::env::vars_os() {
        if name
            .to_str()
            .is_some_and(guard_command::restricted_pytest::changes_the_shell)
        {
            launcher.env_remove(name);
        }
    }
    let (status, timed_out) = process::run_tracked(&mut launcher, signals, timeout_seconds, false)
        .map_err(|error| host_not_started(label, &error))?;
    if timed_out {
        return Err(Failure::with_exit(
            "pytest_restricted_timeout",
            format!("{label} exceeded the {timeout_seconds}-second execution deadline."),
            124,
        ));
    }
    Ok(status.map_or(1, process::exit_code))
}

fn host_not_started(label: &str, error: &std::io::Error) -> Failure {
    Failure::at_site(
        SANDBOX_UNAVAILABLE,
        format!("{label} could not start"),
        error,
    )
}

/// `search_path` without relative entries or entries inside any of `roots`:
/// the checks could plant a `git` or `gh` in either, and a host step would
/// run it unsandboxed.
fn outside_search_path(search_path: &OsStr, roots: &[&Path]) -> OsString {
    let roots: Vec<PathBuf> = roots.iter().map(|root| resolved(root)).collect();
    let kept: Vec<PathBuf> = std::env::split_paths(search_path)
        .filter(|entry| {
            let entry_root = resolved(entry);
            entry.is_absolute() && !roots.iter().any(|root| entry_root.starts_with(root))
        })
        .collect();
    std::env::join_paths(kept).unwrap_or_default()
}

/// An absolute path with its links followed as far as it exists and the
/// rest joined as written, as `Path.resolve()` answers.
fn resolved(path: &Path) -> PathBuf {
    let mut resolved = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(name) => {
                resolved.push(name);
                if let Ok(real) = resolved.canonicalize() {
                    resolved = real;
                }
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    resolved
}

#[cfg(test)]
#[path = "contained_workspace_sink_split_tests.rs"]
mod tests;
