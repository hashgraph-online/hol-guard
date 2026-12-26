//! `hol-guard browser relay`: the experimental DevTools protocol relay (BP-T083, ADR 0017).
//!
//! The relay listens on loopback, behind a capability path it prints once, and relays one driver
//! connection at a time to the browser's debugging endpoint. Each driver command is decided by the
//! resident authority as a call to the shipped `browser.cdp-relay` profile, on behalf of the named
//! harness (`browser_relay_decider`). A held command answers the driver with an error and its
//! review waits in the Guard inbox; the driver retries once it is allowed.

use std::path::PathBuf;
use std::sync::Arc;

use guard_browser_relay::command::RelayDecider;
use guard_browser_relay::serve::{DeciderFactory, Relay, RelayConfig};
use guard_browser_relay::upstream::Upstream;
use guard_command::browser_relay_action::RELAY_SERVER_NAME;

use crate::browser_driver_page_load::{listed_tools, PageLoads};
use crate::browser_relay_call_cover::Coverage;
use crate::browser_relay_decider::AuthorityDecider;
use crate::mcp_relay_args::{normalize_workspace, RelayArgs};
use crate::mcp_relay_lane::{note, startup, DaemonKick, Gate, STARTUP_BUDGET};
use crate::mcp_relay_launch::{inherited_environment, prepare, Launch};
use crate::mcp_relay_resident::{ProcessFacts, ResidentRelayAuthority};

/// The word after `browser` that names this command.
pub(crate) const WORD: &str = "relay";

/// Every agent whose MCP proxy is the relay, and which the protocol relay may name.
pub(crate) const HARNESSES: [&str; 7] = [
    "claude-code",
    "cline",
    "codex",
    "copilot",
    "cursor",
    "hermes",
    "opencode",
];

pub(crate) const USAGE: &str = "usage: hol-guard browser relay --harness HARNESS --upstream URL \
[--listen-port PORT] [--workspace FOLDER] --experimental";

const HELP: &str = "usage: hol-guard browser relay --harness HARNESS --upstream URL \
[--listen-port PORT] [--workspace FOLDER] --experimental

Relay a browser automation driver to a browser's debugging endpoint, with every protocol command
decided by Guard. The relay prints one loopback endpoint; give it to the driver in place of the
browser's own. A held command answers the driver with an error and waits in the Guard inbox.

options:
  --harness HARNESS    The agent the driver works for: claude-code, cline, codex, copilot,
                       cursor, hermes or opencode
  --upstream URL       The browser's debugging endpoint, http://HOST:PORT or its browser socket URL
  --listen-port PORT   The loopback port to listen on (default: any free port)
  --workspace FOLDER   The workspace the agent works in (default: the current folder)
  --experimental       Required: the relay is experimental
";

/// What the command was asked to do.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Parsed {
    Help,
    Run(Options),
}

/// One relay launch.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Options {
    pub(crate) guard_home: PathBuf,
    pub(crate) harness: &'static str,
    pub(crate) upstream: String,
    pub(crate) listen_port: u16,
    pub(crate) workspace: Option<PathBuf>,
}

/// Whether the first word after any `--guard-home FOLDER` is `relay`.
pub(crate) fn is_relay(argv: &[String]) -> bool {
    let mut words = argv.iter();
    while let Some(word) = words.next() {
        if word == "--guard-home" {
            words.next();
        } else if !word.starts_with("--guard-home=") {
            return word == WORD;
        }
    }
    false
}

fn value<'a>(words: &mut impl Iterator<Item = &'a String>, flag: &str) -> Result<String, String> {
    words
        .next()
        .filter(|value| !value.starts_with("--"))
        .cloned()
        .ok_or_else(|| format!("{flag} needs a value"))
}

/// Parse the words after `browser`.
pub(crate) fn parse(argv: &[String]) -> Result<Parsed, String> {
    let mut guard_home = None;
    let mut harness = None;
    let mut upstream = None;
    let mut listen_port = 0;
    let mut workspace = None;
    let mut experimental = false;
    let mut words = argv.iter();
    while let Some(word) = words.next() {
        let (flag, inline) = match word.split_once('=') {
            Some((flag, inline)) if flag.starts_with("--") => (flag, Some(inline.to_owned())),
            _ => (word.as_str(), None),
        };
        let mut take = |name: &str| match inline.clone() {
            Some(inline) => Ok(inline),
            None => value(&mut words, name),
        };
        match flag {
            WORD => {}
            "-h" | "--help" => return Ok(Parsed::Help),
            "--experimental" => experimental = true,
            "--guard-home" => guard_home = Some(PathBuf::from(take(flag)?)),
            "--harness" => {
                let name = take(flag)?;
                let known = HARNESSES.iter().copied().find(|known| *known == name);
                harness = Some(known.ok_or_else(|| format!("unknown harness: {name}"))?);
            }
            "--upstream" => {
                let endpoint = take(flag)?;
                Upstream::parse(&endpoint).map_err(|_| "--upstream is not a debugging endpoint")?;
                upstream = Some(endpoint);
            }
            "--listen-port" => {
                listen_port = take(flag)?
                    .parse()
                    .map_err(|_| "--listen-port is not a port")?;
            }
            "--workspace" => workspace = normalize_workspace(&take(flag)?),
            other => return Err(format!("unrecognized argument: {other}")),
        }
    }
    if !experimental {
        return Err("the relay is experimental; pass --experimental".to_owned());
    }
    Ok(Parsed::Run(Options {
        guard_home: guard_home.ok_or("--guard-home is required")?,
        harness: harness.ok_or("--harness is required")?,
        upstream: upstream.ok_or("--upstream is required")?,
        listen_port,
        workspace,
    }))
}

/// The relay server's arguments. They name the harness only.
pub(crate) fn relay_words(harness: &str) -> Vec<String> {
    ["browser", WORD, "--harness", harness]
        .map(str::to_owned)
        .to_vec()
}

/// The relay server's identity. Its arguments name the harness and never the upstream, so the
/// server keeps one identity, and its approvals, whichever browser it relays to.
pub(crate) fn relay_args(options: &Options, command: String) -> RelayArgs {
    RelayArgs {
        harness: options.harness,
        elicitation_capable: false,
        config_path: options
            .guard_home
            .join("browser-relay")
            .to_string_lossy()
            .into_owned(),
        guard_home: options.guard_home.clone(),
        home: None,
        workspace: options.workspace.clone(),
        server_name: RELAY_SERVER_NAME.to_owned(),
        server_id: None,
        source_scope: "project".to_owned(),
        transport: if options.harness == "opencode" {
            "local"
        } else {
            "stdio"
        }
        .to_owned(),
        command,
        args: relay_words(options.harness),
        server_env_keys: Vec::new(),
    }
}

/// A fresh resident authority for one server whose lane is ready, or is still warming up.
fn ready_authority(args: &RelayArgs, launch: &Launch) -> ResidentRelayAuthority {
    let mut authority = ResidentRelayAuthority::new(args, launch, &ProcessFacts::current());
    let workspace = authority.lane_workspace().unwrap_or_default().to_owned();
    let mut kick = DaemonKick::new(args, &[], std::path::Path::new(&workspace));
    let gate = startup(
        &mut |deadline| authority.lane_ready(deadline),
        &mut kick,
        STARTUP_BUDGET,
    );
    note(&gate);
    let warming = matches!(gate, Gate::NotReady(_));
    authority.with_kick(Box::new(kick)).warming(warming)
}

/// The server of a connected driver, as the MCP relay of this process runs it.
#[derive(Clone)]
pub(crate) struct DriverServer {
    pub(crate) args: RelayArgs,
    pub(crate) launch: Launch,
}

/// A decider for one driver connection. `driver` is the server page loads are decided on, when
/// Guard started the browser.
pub(crate) fn connection_decider(
    args: &RelayArgs,
    launch: &Launch,
    coverage: Coverage,
    driver: Option<DriverServer>,
) -> Box<dyn RelayDecider> {
    let mut decider =
        AuthorityDecider::new(ready_authority(args, launch), Vec::new()).covered(coverage);
    decider = decider.held_by(crate::browser_live::relay::SessionHold::new(
        args.guard_home.clone(),
    ));
    if let (Coverage::Started(package), Some(driver)) = (coverage, driver) {
        decider = decider.recording_downloads(args.guard_home.clone());
        decider = decider.page_loads(PageLoads::new(
            package,
            Box::new(listed_tools),
            Box::new(move || ready_authority(&driver.args, &driver.launch).deciding_page_loads()),
        ));
    }
    Box::new(decider)
}

fn fail(reason: &str, status: i32) -> i32 {
    crate::runtime_output::stderr_line(format_args!("hol-guard browser relay: {reason}"));
    status
}

/// Run `browser relay`; the process exit code.
pub(crate) fn run(argv: &[String]) -> i32 {
    let options = match parse(argv) {
        Ok(Parsed::Help) => {
            print!("{HELP}");
            return 0;
        }
        Ok(Parsed::Run(options)) => options,
        Err(message) => {
            eprintln!("{USAGE}");
            return fail(&message, 2);
        }
    };
    let Ok(upstream) = Upstream::parse(&options.upstream) else {
        return fail("--upstream is not a debugging endpoint", 2);
    };
    let command = match std::env::current_exe() {
        Ok(exe) => exe.to_string_lossy().into_owned(),
        Err(_) => return fail("browser_relay_executable_unavailable", 1),
    };
    let cwd = match options
        .workspace
        .clone()
        .map_or_else(std::env::current_dir, Ok)
    {
        Ok(cwd) => cwd,
        Err(_) => return fail("browser_relay_cwd_unavailable", 1),
    };
    let args = relay_args(&options, command);
    let launch = match prepare(&args, &inherited_environment(), &cwd) {
        Ok(launch) => launch,
        Err(reason) => return fail(&reason, 1),
    };
    let relay = match Relay::bind(RelayConfig {
        upstream,
        listen_port: options.listen_port,
        upstream_header: None,
    }) {
        Ok(relay) => relay.stopped_when(crate::browser_live::relay::stop_check(
            options.guard_home.clone(),
        )),
        Err(error) => return fail(&format!("cannot listen: {error}"), 1),
    };
    // The endpoint carries the capability: printed once, here, and never logged.
    println!("{}", relay.endpoint());
    let factory: Arc<DeciderFactory> =
        Arc::new(move || connection_decider(&args, &launch, Coverage::None, None));
    match relay.serve(factory) {
        Ok(()) => 0,
        Err(error) => fail(&format!("listener stopped: {error}"), 1),
    }
}

#[cfg(test)]
#[path = "browser_relay_cli_tests.rs"]
mod tests;
