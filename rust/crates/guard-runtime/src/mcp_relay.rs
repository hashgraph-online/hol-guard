//! `hol-guard-runtime mcp-relay <python proxy argv>`: native MCP stdio relay.
//!
//! The relay owns the MCP server child end to end: it parses the installed
//! `guard <harness>-mcp-proxy` command line, launches the verified executable
//! with the scrubbed environment, and relays JSON-RPC between the host on
//! stdio and the child without a Python process or per-frame resident round
//! trips. Every `tools/call` is decided in one round trip to the resident's
//! `mcp_relay_decide` op, and anything it does not decide is blocked. A lane
//! that is not ready at startup keeps the session native as well
//! (`mcp_relay_lane`): its first call waits for a lane the daemon is still
//! preparing, and each call the lane cannot decide is refused.
//!
//! The child session runs in its own process group on unix and in a
//! kill-on-close JobObject on Windows.

/// `hol-guard-runtime` subcommand that runs the relay.
pub(crate) const RELAY_COMMAND: &str = "mcp-relay";

/// Capability string installers gate relay selection on.
pub(crate) const RELAY_FEATURE: &str = "mcp-stdio-relay-v1";
/// This relay never hands a session to the retired Python proxy.
pub(crate) const NO_PYTHON_HANDOFF_FEATURE: &str = "mcp-stdio-relay-no-python-handoff-v1";
/// Capabilities advertised together for the native-only MCP relay.
pub(crate) const RELAY_FEATURES: [&str; 2] = [RELAY_FEATURE, NO_PYTHON_HANDOFF_FEATURE];

/// Run the relay; returns the process exit status.
pub(crate) fn run(python_argv: &[String]) -> i32 {
    session::run(python_argv)
}

mod session {
    use std::io;

    use crate::guard_config_load::approval_wait_timeout_seconds;
    use crate::mcp_relay_args::{parse, RelayArgs};
    use crate::mcp_relay_box_failure::{launch_refused, Shared, BOX_REFUSED};
    use crate::mcp_relay_browser_managed::manage;
    use crate::mcp_relay_core::{
        child_response_timeout, inline_approval_timeout, ChildLink, Relay, RelayExit,
    };
    use crate::mcp_relay_host::{HostLink, LineHost};
    use crate::mcp_relay_lane::{note, startup, DaemonKick, Gate, STARTUP_BUDGET};
    use crate::mcp_relay_launch::{inherited_environment, prepare, spawn, Launch};
    use crate::mcp_relay_resident::{ProcessFacts, ResidentRelayAuthority};

    fn fail(reason: &str, status: i32) -> i32 {
        crate::runtime_output::stderr_line(format_args!("hol-guard mcp-relay: {reason}"));
        status
    }

    /// A server that qualified for the box and could not be launched in it is
    /// never started outside it. The client's requests get the reason by name.
    fn refuse_unboxed_start<H: HostLink>(
        args: &RelayArgs,
        open_host: impl FnOnce() -> Result<H, String>,
    ) -> i32 {
        let message = launch_refused(&args.server_name, args.harness);
        fail(&message, 1);
        match open_host() {
            Ok(host) => Shared::new(host).refuse_all(&message),
            Err(reason) => fail(&reason, 1),
        }
    }

    fn stdio_host() -> Result<LineHost<io::Stdout>, String> {
        LineHost::spawn(io::stdin(), io::stdout())
    }

    /// Gate all subsequent startup side effects on the prepared launch.
    /// The injected host and continuation let tests exercise the actual
    /// refusal path without requiring a Linux namespace or starting a daemon.
    pub(super) fn start<H: HostLink>(
        args: &RelayArgs,
        launch: Launch,
        check: impl FnOnce(&RelayArgs, &Launch) -> Result<Vec<String>, String>,
        open_host: impl FnOnce() -> Result<H, String>,
        continue_start: impl FnOnce(Launch) -> i32,
    ) -> i32 {
        if let Err(reason) = check(args, &launch) {
            if reason == BOX_REFUSED {
                return refuse_unboxed_start(args, open_host);
            }
            return fail(&reason, 1);
        }
        continue_start(launch)
    }

    pub(super) fn run(python_argv: &[String]) -> i32 {
        // The host reads this relay's stdio to EOF, so no child the relay
        // starts (a detached daemon launch included) may hold it open.
        #[cfg(windows)]
        guard_runtime_windows_process::disinherit_standard_handles();
        let args = match parse(python_argv) {
            Ok(args) => args,
            Err(reason) => return fail(&reason, 2),
        };
        let configured =
            match approval_wait_timeout_seconds(&args.guard_home, args.workspace.as_deref()) {
                Ok(seconds) => seconds,
                Err(reason) => return fail(&reason, 1),
            };
        let cwd = match args.workspace.clone() {
            Some(workspace) => workspace,
            None => match std::env::current_dir() {
                Ok(cwd) => cwd,
                Err(_) => return fail("mcp_relay_cwd_unavailable", 1),
            },
        };
        let inherited = inherited_environment();
        let launch = match prepare(&args, &inherited, &cwd) {
            Ok(launch) => launch,
            Err(reason) => return fail(&reason, 1),
        };
        start(
            &args,
            launch,
            crate::mcp_relay_box::argv,
            stdio_host,
            |launch| serve(&args, launch, &inherited, &cwd, python_argv, configured),
        )
    }

    fn serve(
        args: &RelayArgs,
        mut launch: Launch,
        inherited: &std::collections::BTreeMap<String, String>,
        cwd: &std::path::Path,
        python_argv: &[String],
        configured: i64,
    ) -> i32 {
        // Only the spawned arguments change; the identity above keeps the configured ones.
        let managed = match manage(args, &mut launch, inherited, cwd) {
            Ok(managed) => managed,
            Err(reason) => return fail(&reason, 1),
        };
        let mut authority = ResidentRelayAuthority::new(args, &launch, &ProcessFacts::current());
        // Before any stdin byte is read or the child exists, so a session
        // whose lane the daemon is still preparing starts warming.
        let workspace = authority.lane_workspace().unwrap_or_default().to_owned();
        let mut kick = DaemonKick::new(args, python_argv, std::path::Path::new(&workspace));
        let gate = startup(
            &mut |deadline| authority.lane_ready(deadline),
            &mut kick,
            STARTUP_BUDGET,
        );
        note(&gate);
        let warming = matches!(gate, Gate::NotReady(_));
        let authority = authority
            .with_kick(Box::new(kick))
            .warming(warming)
            .covering(managed.coverage);
        let mut child = match spawn(args, &launch) {
            Ok(child) => child,
            Err(reason) if reason == BOX_REFUSED => return refuse_unboxed_start(args, stdio_host),
            Err(reason) => return fail(&reason, 1),
        };
        let host = match stdio_host() {
            Ok(host) => host,
            Err(reason) => {
                child.quarantine();
                return fail(&reason, 1);
            }
        };
        let timeout = child_response_timeout(configured);
        let inline_timeout = inline_approval_timeout(configured);
        let mut relay = Relay::new(child, host, authority, timeout, inline_timeout);
        let outcome = relay.serve();
        let mut child = relay.into_child();
        let code = match outcome {
            Ok(RelayExit::HostClosed | RelayExit::TimedOut) => child.shutdown(),
            Err(reason) => {
                child.quarantine();
                fail(&reason, 1)
            }
        };
        // The driver has gone, so its browser goes first and then what the session was allowed.
        drop(managed);
        crate::browser_session_end::finish(&args.guard_home);
        code
    }
}

#[cfg(all(test, unix))]
#[path = "mcp_relay_tests.rs"]
mod tests;
