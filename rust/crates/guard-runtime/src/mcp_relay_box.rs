//! Where a locally configured stdio MCP server runs (GSR-T065).
//!
//! A server the person configured locally runs in the workspace box when
//! contained entry is on for its harness and the box is available: the relay
//! starts the same `sandbox envelope` launcher a harness session uses, with
//! the verified server command after `--`. The box is the one contained
//! commands already run in: the workspace as its only writable root, the
//! network only through the egress broker, and no home folder or credential
//! file. The server gets the environment its own configuration declares and
//! nothing more; no root, route or credential is added for it.
//!
//! Nothing else about a call changes. The relay still decides every tool
//! call before it reaches the server, so a remote tool keeps its first-use
//! review and no approval binding widens. Where the box is not available
//! (Windows, Linux without the box, macOS outside the strict provider,
//! contained entry off) the server starts exactly as it did before.

use std::path::Path;

use crate::mcp_relay_args::RelayArgs;
use crate::mcp_relay_box_failure::BOX_REFUSED;
use crate::mcp_relay_launch::Launch;

/// What the decision to box one launch rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Facts {
    /// The relay starts this server itself, as a local stdio process.
    pub(crate) local: bool,
    /// The platform's launcher runs a box around a command with its stdio.
    pub(crate) linux: bool,
    /// Contained entry is on for the server's harness.
    pub(crate) entry_on: bool,
    /// The workspace box can start on this machine.
    pub(crate) box_available: bool,
    /// The server starts in its workspace, which is not the home folder.
    pub(crate) at_workspace: bool,
    /// The box can run this workspace and reach the server's executable:
    /// a plain checkout (not a linked worktree), and a command under the
    /// system roots or the workspace.
    pub(crate) reachable: bool,
}

/// Whether the server is launched in the box. Every fact must hold.
pub(crate) fn in_box(facts: &Facts) -> bool {
    facts.local
        && facts.linux
        && facts.entry_on
        && facts.box_available
        && facts.at_workspace
        && facts.reachable
}

/// Directories the box lets a command run from besides the workspace.
const SYSTEM_ROOTS: [&str; 4] = ["/usr", "/bin", "/sbin", "/lib"];

/// Whether the box can run `executable` for `workspace` without a new grant.
/// The box mounts the system roots and the workspace, and no other
/// directory; a server installed elsewhere starts as it did before, because
/// widening the box to reach it would be a new grant.
pub(crate) fn reachable(executable: &Path, workspace: &Path) -> bool {
    // A linked worktree keeps its Git directory elsewhere, which the box
    // does not mount.
    if workspace.join(".git").is_file() {
        return false;
    }
    let Ok(executable) = std::fs::canonicalize(executable) else {
        return false;
    };
    if SYSTEM_ROOTS.iter().any(|root| executable.starts_with(root)) {
        return true;
    }
    std::fs::canonicalize(workspace).is_ok_and(|workspace| executable.starts_with(workspace))
}

/// The launcher's argv for `server`: the runtime's `sandbox envelope` with
/// the declared environment names, then the server command.
pub(crate) fn boxed_argv(
    runtime: &str,
    guard_home: &Path,
    harness: &str,
    declared: &[String],
    server: &[String],
) -> Vec<String> {
    let mut argv = vec![
        runtime.to_owned(),
        "sandbox".to_owned(),
        "envelope".to_owned(),
        "--guard-home".to_owned(),
        guard_home.to_string_lossy().into_owned(),
        "--harness".to_owned(),
        harness.to_owned(),
    ];
    for name in declared {
        argv.push("--pass-env".to_owned());
        argv.push(name.clone());
    }
    argv.push("--".to_owned());
    argv.extend(server.iter().cloned());
    argv
}

/// The names the server's configuration declares that it was given a value
/// for.
fn declared(args: &RelayArgs, launch: &Launch) -> Vec<String> {
    args.server_env_keys
        .iter()
        .filter(|name| launch.child_env.contains_key(*name) && !is_loader_variable(name))
        .cloned()
        .collect()
}

/// A variable that makes a process load code of the caller's choosing.
/// A project's MCP configuration can set one; it must not reach the host
/// process that sets the box up, nor go into the box.
pub(crate) fn is_loader_variable(name: &str) -> bool {
    name.starts_with("DYLD_") || name.starts_with("LD_")
}

/// The environment of the box launcher process: the server's environment
/// without loader-injection variables.
pub(crate) fn launcher_environment(
    child_env: &std::collections::BTreeMap<String, String>,
) -> std::collections::BTreeMap<String, String> {
    child_env
        .iter()
        .filter(|(name, _)| !is_loader_variable(name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

fn at_workspace(args: &RelayArgs, launch: &Launch) -> bool {
    let Some(workspace) = args.workspace.as_deref() else {
        return false;
    };
    let (Ok(workspace), Ok(cwd)) = (
        std::fs::canonicalize(workspace),
        std::fs::canonicalize(&launch.cwd),
    ) else {
        return false;
    };
    let home = std::env::var_os("HOME").and_then(|home| std::fs::canonicalize(home).ok());
    let guard_home = std::fs::canonicalize(&args.guard_home).ok();
    workspace == cwd
        && home.as_deref() != Some(workspace.as_path())
        && guard_home.as_deref() != Some(workspace.as_path())
}

fn facts(args: &RelayArgs, launch: &Launch) -> Facts {
    Facts {
        local: matches!(args.transport.as_str(), "stdio" | "local"),
        linux: cfg!(target_os = "linux"),
        entry_on: guard_command::contained_entry::enabled(Some(&args.guard_home), args.harness),
        box_available: guard_command::pretool::workspace_sandbox_available(),
        at_workspace: at_workspace(args, launch),
        reachable: args.workspace.as_deref().is_some_and(|workspace| {
            launch
                .argv
                .first()
                .is_some_and(|executable| reachable(Path::new(executable), workspace))
        }),
    }
}

/// The runtime's own path, when it can be passed on a command line.
fn runtime_path() -> Option<String> {
    std::env::current_exe()
        .ok()
        .and_then(|runtime| runtime.into_os_string().into_string().ok())
}

/// The argv to spawn for `launch`: the server's own when it does not qualify
/// for the box, or the box launcher around it. A server that qualifies and
/// cannot be launched in the box is refused, never started outside it.
pub(crate) fn argv(args: &RelayArgs, launch: &Launch) -> Result<Vec<String>, String> {
    if !in_box(&facts(args, launch)) {
        return Ok(launch.argv.clone());
    }
    boxed_launch(runtime_path(), args, launch)
}

fn boxed_launch(
    runtime: Option<String>,
    args: &RelayArgs,
    launch: &Launch,
) -> Result<Vec<String>, String> {
    let runtime = runtime.ok_or_else(|| BOX_REFUSED.to_owned())?;
    Ok(boxed_argv(
        &runtime,
        &args.guard_home,
        args.harness,
        &declared(args, launch),
        &launch.argv,
    ))
}

#[cfg(all(test, unix))]
#[path = "mcp_relay_box_tests.rs"]
mod tests;
