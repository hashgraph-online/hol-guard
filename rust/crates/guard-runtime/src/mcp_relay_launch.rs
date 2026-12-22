//! Child launch for the native MCP relay (`_prepare_launch`/`_start_process`).
//!
//! The scrubbed environment, the runtime launch identity, the verified
//! executable and the post-spawn identity check all come from the same
//! `guard_command` authorities the resident serves to the Python proxy; the
//! relay calls them in-process and launches only the verified executable.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};

use guard_command::launch_identity::{
    build_runtime_launch_identity, resolved_runtime_launch_executable,
    runtime_launch_identity_matches,
};
use guard_command::mcp_launch_environment::build_launch_environment;
use guard_command::mcp_stdio_session::{LiveMcpSession, QuietEdge, SessionEvent};
use serde_json::Value;

use crate::mcp_relay_args::RelayArgs;
use crate::mcp_relay_box_failure::BOX_REFUSED;
use crate::mcp_relay_core::{ChildEof, ChildLink, Quiet};

const ORIGIN_HARNESS_ENV: &str = "HOL_GUARD_ORIGIN_HARNESS";
const UNVERIFIED: &str = "Guard runtime MCP server executable could not be verified.";
const IDENTITY_CHANGED: &str =
    "Guard runtime MCP server launch identity changed while the child process was starting.";
/// How long a child may take to exit after its input closes.
const EXIT_GRACE: Duration = Duration::from_secs(5);
const EXIT_POLL: Duration = Duration::from_millis(25);
/// How long a boxed server whose output closed may take to report its exit.
const BOXED_EXIT_WAIT: Duration = Duration::from_secs(1);

/// A verified launch, ready to spawn.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Launch {
    pub(crate) argv: Vec<String>,
    pub(crate) launch_env: BTreeMap<String, String>,
    pub(crate) child_env: BTreeMap<String, String>,
    pub(crate) identity: Value,
    pub(crate) cwd: PathBuf,
}

/// The process environment as UTF-8 pairs (non-UTF-8 entries are dropped).
pub(crate) fn inherited_environment() -> BTreeMap<String, String> {
    std::env::vars_os()
        .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)))
        .collect()
}

fn env_value(env: &BTreeMap<String, String>) -> Value {
    Value::Object(
        env.iter()
            .map(|(key, value)| (key.clone(), Value::String(value.clone())))
            .collect(),
    )
}

fn arg_values(args: &RelayArgs) -> Vec<Value> {
    args.args.iter().cloned().map(Value::String).collect()
}

/// The inherited value of one configured name. Windows environment names
/// are case-insensitive, as Python's `os.environ` reads them there, so a
/// configured name whose casing differs from the inherited one still finds it.
fn inherited_value<'a>(
    inherited: &'a BTreeMap<String, String>,
    key: &str,
    fold_case: bool,
) -> Option<&'a String> {
    inherited.get(key).or_else(|| {
        fold_case
            .then(|| {
                inherited
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(key))
                    .map(|(_, value)| value)
            })
            .flatten()
    })
}

/// `_prepare_launch` plus the executable check of `_start_process`.
pub(crate) fn prepare(
    args: &RelayArgs,
    inherited: &BTreeMap<String, String>,
    cwd: &Path,
) -> Result<Launch, String> {
    let configured: BTreeMap<String, String> = args
        .server_env_keys
        .iter()
        .filter_map(|key| {
            let value = inherited_value(inherited, key, cfg!(windows))?;
            Some((key.clone(), value.clone()))
        })
        .collect();
    let launch_env = build_launch_environment(inherited, &configured);
    let mut child_env = launch_env.clone();
    child_env.insert(ORIGIN_HARNESS_ENV.to_owned(), args.harness.to_owned());
    let identity = build_runtime_launch_identity(
        &Value::String(args.command.clone()),
        &arg_values(args),
        true,
        false,
        launch_env.get("PATH").map(String::as_str),
        Some(cwd),
        None,
        Some(&env_value(&launch_env)),
    );
    let executable = resolved_runtime_launch_executable(&identity)
        .filter(|executable| !executable.is_empty())
        .ok_or_else(|| {
            // The reason code (never the path) says why, so a stalled relay lane is diagnosable.
            let executable = &identity["executable"];
            let code = |key: &str| executable[key].as_str().unwrap_or("none").to_owned();
            let (status, reason) = (code("status"), code("reason"));
            crate::runtime_output::stderr_line(format_args!(
                "hol-guard mcp-relay: executable_unverified status={status} reason={reason}"
            ));
            UNVERIFIED.to_owned()
        })?;
    let mut argv = vec![executable];
    argv.extend(args.args.iter().cloned());
    Ok(Launch {
        argv,
        launch_env,
        child_env,
        identity,
        cwd: cwd.to_path_buf(),
    })
}

/// `_verify_post_spawn_launch_identity`.
fn identity_still_matches(args: &RelayArgs, launch: &Launch) -> bool {
    runtime_launch_identity_matches(
        &launch.identity,
        &Value::String(args.command.clone()),
        &arg_values(args),
        true,
        false,
        launch.launch_env.get("PATH").map(String::as_str),
        Some(&launch.cwd),
        Some(&env_value(&launch.launch_env)),
    )
}

/// Spawn the verified executable and re-check its launch identity.
pub(crate) fn spawn(args: &RelayArgs, launch: &Launch) -> Result<LiveChild, String> {
    let home = launch
        .child_env
        .get("HOME")
        .filter(|home| !home.is_empty())
        .map(PathBuf::from);
    // The server's own command, or the box launcher around it (GSR-T065).
    let argv = crate::mcp_relay_box::argv(args, launch)?;
    let boxed = argv != launch.argv;
    // The box launcher runs in the host before the box exists, so a loader
    // variable from the server's configuration must not reach it.
    let launcher_env;
    let env = if boxed {
        launcher_env = crate::mcp_relay_box::launcher_environment(&launch.child_env);
        &launcher_env
    } else {
        &launch.child_env
    };
    let (session, process) = LiveMcpSession::spawn(
        &argv,
        Some(env),
        home.as_deref(),
        Some(&launch.cwd),
        Arc::new(AtomicBool::new(false)),
    )
    // A server that was to run in the box and could not start there is
    // reported by name, never started outside the box instead.
    .map_err(|reason| {
        if boxed {
            BOX_REFUSED.to_owned()
        } else {
            reason
        }
    })?;
    let mut child = LiveChild {
        session,
        process,
        boxed,
    };
    if !identity_still_matches(args, launch) {
        child.quarantine();
        return Err(IDENTITY_CHANGED.to_owned());
    }
    Ok(child)
}

/// The spawned MCP server and its stdio session.
pub(crate) struct LiveChild {
    session: LiveMcpSession,
    process: Child,
    /// The server runs inside the workspace box (GSR-T065).
    boxed: bool,
}

/// `int(process.returncode or 0)` as the Python CLI's exit status.
/// A Windows process always has an exit code; a signal exists only on unix.
pub(crate) fn exit_code(status: ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        status
            .code()
            .unwrap_or_else(|| status.signal().map_or(1, |signal| (256 - signal) & 0xff))
    }
    #[cfg(not(unix))]
    {
        status.code().unwrap_or(1)
    }
}

impl LiveChild {
    /// The exit code of a boxed server that has ended, waiting briefly for a
    /// server whose output closed just before it exits. `None` for a server
    /// outside the box, or one still running.
    pub(crate) fn boxed_exit(&mut self) -> Option<i32> {
        if !self.boxed {
            return None;
        }
        let deadline = Instant::now() + BOXED_EXIT_WAIT;
        loop {
            match self.process.try_wait() {
                Ok(Some(status)) => return Some(exit_code(status)),
                Ok(None) if Instant::now() < deadline => std::thread::sleep(EXIT_POLL),
                Ok(None) | Err(_) => return None,
            }
        }
    }

    /// Close the child's input, give it `EXIT_GRACE` to exit, then stop it.
    /// Returns the relay's exit status.
    pub(crate) fn shutdown(mut self) -> i32 {
        self.session.close_input();
        let deadline = Instant::now() + EXIT_GRACE;
        let status = loop {
            match self.process.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if Instant::now() < deadline => std::thread::sleep(EXIT_POLL),
                Ok(None) | Err(_) => break None,
            }
        };
        self.session.close(&mut self.process);
        status.map_or(1, exit_code)
    }
}

impl ChildLink for LiveChild {
    fn send(&mut self, message: &Value) -> Result<(), String> {
        self.session.write(message)
    }

    fn next(&mut self, timeout: Duration) -> Result<Option<Value>, ChildEof> {
        self.session
            .next_event(timeout)
            .map(|event| event.map(event_frame))
            .map_err(|_| ChildEof)
    }

    fn next_quiet(&mut self, quiet: Duration) -> Result<Quiet, ChildEof> {
        Ok(
            match self.session.next_event_quiet(quiet).map_err(|_| ChildEof)? {
                QuietEdge::Silent => Quiet::Silent,
                QuietEdge::Event(event) => Quiet::Frame(event_frame(event)),
                QuietEdge::Busy => Quiet::Busy,
            },
        )
    }

    fn quarantine(&mut self) {
        self.session.close(&mut self.process);
    }
}

fn event_frame(event: SessionEvent) -> Value {
    match event {
        SessionEvent::ChildResponse(frame)
        | SessionEvent::ChildRequest(frame)
        | SessionEvent::ChildNotification(frame) => frame,
    }
}

#[cfg(all(test, unix))]
#[path = "mcp_relay_launch_tests.rs"]
mod tests;
