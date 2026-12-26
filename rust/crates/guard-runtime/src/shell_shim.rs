//! Guard's shell shim (GSB-T046, ADR 0028 decision 2).
//!
//! Where a harness lets Guard choose its shell, install points it at a link
//! to this runtime laid out as `<guard home>/shell/<harness>/bash`.
//! Only bash is linked: the box runs a call as POSIX shell text, the way
//! Guard reads it, so a zsh call would run under a shell it was not written for.
//! The shim is recognized from the executable's own path, never from the
//! name its caller passes, and the real shell is the system one at a fixed
//! absolute path, never a `PATH` lookup.
//!
//! - A `-c` call that carries a live host receipt Guard's hook issued for
//!   that exact text, harness, session and directory runs on the host, with
//!   the arguments it was given, unchanged (see [`crate::shell_receipt`]).
//!   The session is read from the variable the harness profile names; a
//!   harness that names none never runs a call on the host.
//! - Every other `-c` call goes to the box through the contained workspace
//!   sink, which asks Guard's authority for the call again, runs the box
//!   self-check before a session's first brokered run, and refuses rather
//!   than run on the host. A receipt that fails to match therefore costs a
//!   box run, never a host run.
//! - A call Guard's hook already rewrote into this runtime's contained sink
//!   goes to that sink directly, never through a shell, so the shim and the
//!   rewrite never box a call twice. Only the exact text the hook writes
//!   qualifies; anything else is an ordinary call and goes to the box.
//! - Grok passes its command on descriptor 5 rather than in the arguments;
//!   [`crate::shell_shim_grok`] reads it there, and the call is judged the
//!   same way.
//! - Any other invocation (an interactive shell, a script file) has no call
//!   to judge and runs nowhere.
//!
//! The shim writes no record of its own: the sink's request snapshot is the
//! only thing it leaves, and the sink removes it once read.

use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;
use sha2::{Digest, Sha256};

/// The folder under the Guard home that holds each harness's shim.
pub(crate) const SHIM_DIRECTORY: &str = "shell";
/// Exit status for an invocation the shim will not run.
const REFUSED: i32 = 126;
const REFUSED_TEXT: &str =
    "HOL Guard's shell runs only `-c` commands. Nothing ran; run the command through the agent's shell tool.";
const UNAVAILABLE_TEXT: &str = "HOL Guard could not send this command to its sandbox. Nothing ran.";

/// Where an installed shim sits and which real shell it stands for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Layout {
    pub(crate) guard_home: PathBuf,
    pub(crate) harness: String,
    pub(crate) shell: &'static str,
}

impl Layout {
    /// The shim layout `executable` names, or `None` for any other path,
    /// including the runtime's own name.
    pub(crate) fn from_executable(executable: &Path) -> Option<Self> {
        let shell = match executable.file_name()?.to_str()? {
            "bash" => "/bin/bash",
            _ => return None,
        };
        let harness_directory = executable.parent()?;
        let harness = harness_directory.file_name()?.to_str()?;
        let shim_directory = harness_directory.parent()?;
        if shim_directory.file_name()? != SHIM_DIRECTORY || !canonical_harness_name(harness) {
            return None;
        }
        Some(Self {
            guard_home: shim_directory.parent()?.to_path_buf(),
            harness: harness.to_owned(),
            shell,
        })
    }
}

pub(crate) fn canonical_harness_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// What the shell was asked to do.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Invocation<'a> {
    /// `-c TEXT`, with only login or interactive flags ahead of it and no
    /// positional arguments after it.
    Call(&'a str),
    /// Anything else.
    Other,
}

pub(crate) fn invocation(arguments: &[OsString]) -> Invocation<'_> {
    let mut words = arguments.iter().map(|word| word.to_str());
    loop {
        match words.next() {
            Some(Some("-l" | "--login" | "-i")) => {}
            Some(Some("-c" | "-lc" | "-ic" | "-lic" | "-ilc")) => break,
            _ => return Invocation::Other,
        }
    }
    match (words.next(), words.next()) {
        (Some(Some(text)), None) => Invocation::Call(text),
        _ => Invocation::Other,
    }
}

/// Run as the shim when this executable is installed as one: the exit status
/// for a call that did not replace this process, or `None` when the runtime
/// is not running as a shim.
pub(crate) fn from_invocation() -> Option<i32> {
    let layout = installed_layout()?;
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    Some(run(&layout, &arguments))
}

/// The shim layout this process was started through, if any.
fn installed_layout() -> Option<Layout> {
    // Linux resolves the link in `current_exe`, so the name the harness ran
    // is read from `argv[0]` there. A caller that forges it only moves its
    // own call into the shim, where it runs in the box without a receipt and
    // a failed box self-check refuses it.
    std::env::current_exe()
        .ok()
        .and_then(|executable| Layout::from_executable(&executable))
        .or_else(|| {
            let named = std::path::PathBuf::from(std::env::args_os().next()?);
            Layout::from_executable(&named)
        })
}

/// Whether this process runs as an installed shim. Its box calls stand in
/// for host calls, so a failed box self-check refuses them rather than run
/// them with the network removed (ADR 0028 decision 2).
pub(crate) fn running_as_shim() -> bool {
    installed_layout().is_some()
}

fn run(layout: &Layout, arguments: &[OsString]) -> i32 {
    let Some(call) = call(
        layout,
        arguments,
        crate::shell_shim_grok::command_from_descriptor,
    ) else {
        eprintln!("{REFUSED_TEXT}");
        return REFUSED;
    };
    run_call(layout, &call)
}

/// A call the shim can judge: the text Guard's hook saw, and the arguments
/// that run it on the host, if it may run there.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ShimCall {
    pub(crate) text: String,
    pub(crate) host_arguments: Option<Vec<OsString>>,
}

/// The call `arguments` carry. A Grok call's text is read with `descriptor`.
pub(crate) fn call(
    layout: &Layout,
    arguments: &[OsString],
    descriptor: impl FnOnce() -> Option<String>,
) -> Option<ShimCall> {
    use crate::shell_shim_grok as grok;
    if let Invocation::Call(text) = invocation(arguments) {
        return Some(ShimCall {
            text: text.to_owned(),
            host_arguments: Some(arguments.to_vec()),
        });
    }
    if layout.harness != grok::HARNESS {
        return None;
    }
    let wrapper = grok::wrapper(arguments)?;
    let text = descriptor()?;
    let host_arguments = grok::host_arguments(wrapper, &text);
    Some(ShimCall {
        text,
        host_arguments,
    })
}

fn run_call(layout: &Layout, call: &ShimCall) -> i32 {
    let text = call.text.as_str();
    let Ok(cwd) = std::env::current_dir() else {
        eprintln!("{UNAVAILABLE_TEXT}");
        return REFUSED;
    };
    if let Some(sink) = std::env::current_exe()
        .ok()
        .and_then(|runtime| rewritten_sink(text, &runtime))
    {
        return crate::contained_workspace_sink::run(&sink);
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let session = session(&layout.harness);
    if let Some(host_arguments) = &call.host_arguments {
        if crate::shell_receipt::take(
            &layout.guard_home,
            &layout.harness,
            &session,
            &cwd,
            text,
            now,
        ) {
            let error = std::process::Command::new(layout.shell)
                .arg0(Path::new(layout.shell).file_name().unwrap_or_default())
                .args(host_arguments)
                .exec();
            eprintln!("HOL Guard could not start the shell: {}", error.kind());
            return REFUSED;
        }
    }
    let Some(sink) = sink_arguments(layout, &session, &cwd, text, &std::env::temp_dir()) else {
        eprintln!("{UNAVAILABLE_TEXT}");
        return REFUSED;
    };
    crate::contained_workspace_sink::run(&sink)
}

/// The sink arguments of a call the hook rewrote into this runtime's
/// contained sink: `text` must be exactly the hook's quoting of
/// `<runtime> contained-workspace-sink ARGS...`, with no shell syntax, and
/// the program must be this same runtime. The sink still checks the request
/// digest and asks Guard's authority before it runs anything.
pub(crate) fn rewritten_sink(text: &str, runtime: &Path) -> Option<Vec<String>> {
    let words = crate::mcp_proxy_shlex::split(text)?;
    if crate::mcp_proxy_shlex::join(&words) != text
        || words
            .iter()
            .any(|word| crate::mcp_proxy_shlex::is_control(word))
    {
        return None;
    }
    let (program, rest) = words.split_first()?;
    let (verb, sink) = rest.split_first()?;
    if verb != crate::contained_workspace_sink::SINK_COMMAND {
        return None;
    }
    let same = std::fs::canonicalize(program).ok()? == std::fs::canonicalize(runtime).ok()?;
    same.then(|| sink.to_vec())
}

/// The session `harness`'s shell runs in, from the variable its profile
/// names, or empty when it names none.
fn session(harness: &str) -> String {
    guard_command::harness_delivery::shell_session_variable(harness)
        .and_then(|variable| std::env::var(variable).ok())
        .unwrap_or_default()
}

/// The contained sink's arguments for `text` run in `session` and `cwd`,
/// with its request snapshot written under `temp`.
pub(crate) fn sink_arguments(
    layout: &Layout,
    session: &str,
    cwd: &Path,
    text: &str,
    temp: &Path,
) -> Option<Vec<String>> {
    use crate::hook_direct::contained::request::{write_snapshot, REQUEST_SCHEMA};
    let workspace = std::fs::canonicalize(cwd).ok()?;
    let workspace = workspace.to_str()?;
    let home = std::env::var("HOME").ok().filter(|home| !home.is_empty())?;
    let serialized = serde_json::to_vec(&json!({
        "schema": REQUEST_SCHEMA,
        "workspace": workspace,
        "payload": {
            "hook_event_name": "PreToolUse",
            "tool_name": "bash",
            "tool_input": {"command": text},
            "cwd": workspace,
            "session_id": (!session.is_empty()).then_some(session),
            "tool_call_id": null,
        },

    }))
    .ok()?;
    let request = write_snapshot(temp, &serialized)?;
    let digest = hex::encode(Sha256::digest(&serialized));
    Some(
        [
            "--harness",
            layout.harness.as_str(),
            "--guard-home",
            layout.guard_home.to_str()?,
            "--workspace",
            workspace,
            "--request-file",
            request.to_str()?,
            "--request-sha256",
            digest.as_str(),
            "--home",
            home.as_str(),
        ]
        .map(str::to_owned)
        .to_vec(),
    )
}

#[cfg(test)]
#[path = "shell_shim_tests.rs"]
mod tests;
