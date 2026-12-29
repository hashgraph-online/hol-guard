//! Where a locally configured stdio MCP server runs (GSR-T065).
//!
//! Local MCP boxing requires verified final executable identity and a host-controlled
//! per-call overlay settlement receipt. Neither is established by the session
//! envelope yet. Refuse the previously eligible route rather than start its
//! server unboxed or report success before its writes are settled. Launches
//! outside that eligibility set retain their existing guarded relay behavior.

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

/// Whether the server qualified for the unverified box route. Every fact must hold.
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
    let home = crate::mcp_relay_args::user_home().and_then(|home| std::fs::canonicalize(home).ok());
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

/// Preserve the existing direct guarded route only for launches that did not
/// qualify for boxed MCP. An eligible route must refuse without spawning a
/// wrapper or falling back to an unboxed child.
pub(crate) fn guarded_argv(facts: &Facts, server: &[String]) -> Result<Vec<String>, String> {
    if in_box(facts) {
        Err(BOX_REFUSED.to_owned())
    } else {
        Ok(server.to_vec())
    }
}

/// Check before browser setup and again immediately before child launch.
pub(crate) fn argv(args: &RelayArgs, launch: &Launch) -> Result<Vec<String>, String> {
    guarded_argv(&facts(args, launch), &launch.argv)
}

#[cfg(all(test, unix))]
#[path = "mcp_relay_box_tests.rs"]
mod tests;
