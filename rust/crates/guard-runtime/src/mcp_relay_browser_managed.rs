//! Protocol protection for a browser MCP server: the MCP relay starts the protocol relay in
//! process and hands the driver the relay's endpoint, so every protocol command the driver sends
//! is decided by Guard as well as every tool call.
//!
//! - The two drivers `hol-guard browser connect` sets up (BPN-T054), launched with exactly the
//!   entry it writes, get it without a switch. Guard starts their throwaway browser
//!   (`mcp_relay_started_browser.rs`) and points them at the relay. When that browser or the
//!   relay cannot be prepared, the driver starts its own throwaway browser as before, its tool
//!   calls are still decided, and a notice says protocol protection is off.
//!   `HOL_GUARD_BROWSER_RELAY=off` in the server's environment turns it off.
//! - A launch that names a browser's debugging endpoint (BP-T085) is opt-in:
//!   `HOL_GUARD_BROWSER_RELAY=managed`. With it on, a launch whose endpoint flag cannot be pointed
//!   at the relay is refused rather than started unmanaged: that browser may be the person's own.
//!
//! Only the spawned argument list changes: the server's identity, its approvals and its launch
//! check still use the configured arguments. The relay's endpoint carries its capability, so it is
//! never printed or logged; a different-user peer is refused by the relay's peer check even if it
//! reads the argument.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use guard_browser_relay::serve::{Closer, DeciderFactory, Relay, RelayConfig};
use guard_browser_relay::upstream::{StartedBrowser, Upstream, STARTED_BROWSER_PATH};

use crate::browser_driver_connect::{Driver, DRIVERS};
use crate::browser_relay_call_cover::Coverage;
use crate::browser_relay_cli::{connection_decider, relay_args, DriverServer, Options, HARNESSES};
use crate::mcp_relay_args::RelayArgs;
use crate::mcp_relay_launch::{prepare, Launch};
use crate::mcp_relay_started_browser::GuardBrowser;

/// The switch, read from the relay's own environment: `managed` or `off`.
pub(crate) const BROWSER_RELAY_ENV: &str = "HOL_GUARD_BROWSER_RELAY";

/// Flags that name the browser's debugging endpoint as a URL, in the drivers' kebab, camel and
/// short spellings.
const ENDPOINT_FLAGS: [&str; 4] = ["--cdp-endpoint", "--ws-endpoint", "--wsEndpoint", "-w"];

/// Flags that attach to a browser without a URL the relay could stand in for. A browser URL flag
/// hands the driver's discovery a base it resolves `/json/version` against, which drops the
/// relay's capability path, so those launches are refused too: name the browser socket with
/// `--wsEndpoint` instead.
const UNMANAGEABLE_FLAGS: [&str; 8] = [
    "--remote-debugging-port",
    "--remote-debugging-pipe",
    "--cdp-port",
    "--auto-connect",
    "--autoConnect",
    "--browser-url",
    "--browserUrl",
    "-u",
];

/// Flags that send headers, such as a token, with the debugging connection. The relay opens its
/// own upstream connection and does not carry them, so a launch that needs them is refused rather
/// than started with a connection the browser would turn away.
const HEADER_FLAGS: [&str; 4] = [
    "--wsHeaders",
    "--ws-headers",
    "--cdp-header",
    "--cdp-headers",
];

/// Whether a switch value turns managed mode on. Only the exact value `managed` does, so a
/// misspelling, another case or padding never changes how a server is launched.
pub(crate) fn managed_from(value: Option<&str>) -> bool {
    value == Some("managed")
}

/// Whether a switch value turns protocol protection off for the drivers that have it without one.
pub(crate) fn turned_off(value: Option<&str>) -> bool {
    value.is_some_and(|value| value.trim().eq_ignore_ascii_case("off"))
}

/// The connected driver a launch starts, when it is exactly the entry Guard writes: the pinned
/// package through `npx`, with its own throwaway browser and nothing else.
pub(crate) fn started_driver(command: &str, args: &[String]) -> Option<&'static Driver> {
    let program = command.rsplit(['/', '\\']).next().unwrap_or(command);
    let npx = ["npx", "npx.cmd", "npx.exe"]
        .iter()
        .any(|name| program.eq_ignore_ascii_case(name));
    DRIVERS
        .iter()
        .find(|driver| npx && driver.isolated() && driver.args_for(driver.version()) == args)
}

/// What [`manage`] set up. Dropping it closes the relay and stops the browser Guard started, whose
/// throwaway profile and debugging pipe go with it.
#[derive(Default)]
pub(crate) struct Managed {
    pub(crate) coverage: Coverage,
    browser: Option<Arc<GuardBrowser>>,
    relay: Option<Closer>,
}

impl Drop for Managed {
    fn drop(&mut self) {
        if let Some(relay) = &self.relay {
            relay.close();
        }
        if let Some(browser) = &self.browser {
            browser.close();
        }
    }
}

/// The one endpoint argument of a server's launch.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct EndpointArg {
    /// Index in the server's arguments of the argument that holds the value.
    pub(crate) index: usize,
    /// The flag and `=` before the value when it is written inline.
    pub(crate) prefix: String,
    pub(crate) upstream: String,
}

fn flag_of(argument: &str) -> (&str, Option<&str>) {
    match argument.split_once('=') {
        Some((flag, value)) if flag.starts_with('-') => (flag, Some(value)),
        _ => (argument, None),
    }
}

/// Finds the endpoint argument. `Ok(None)` when the server names no debugging endpoint at all;
/// an error when it attaches in a way the relay cannot stand in for, or names more than one.
pub(crate) fn endpoint_arg(args: &[String]) -> Result<Option<EndpointArg>, String> {
    let mut found = None;
    for (index, argument) in args.iter().enumerate() {
        let (flag, inline) = flag_of(argument);
        if HEADER_FLAGS.contains(&flag) {
            return Err(format!(
                "browser relay managed mode cannot carry the connection headers of {flag}"
            ));
        }
        if UNMANAGEABLE_FLAGS.contains(&flag) {
            return Err(format!(
                "browser relay managed mode needs the endpoint as a URL, not {flag}"
            ));
        }
        if !ENDPOINT_FLAGS.contains(&flag) {
            continue;
        }
        if found.is_some() {
            return Err("browser relay managed mode found more than one endpoint flag".to_owned());
        }
        let (index, prefix, upstream) = match inline {
            Some(value) => (index, format!("{flag}="), value.to_owned()),
            None => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| format!("{flag} has no endpoint"))?;
                (index + 1, String::new(), value.clone())
            }
        };
        found = Some(EndpointArg {
            index,
            prefix,
            upstream,
        });
    }
    Ok(found)
}

/// The value the driver gets in place of `upstream`: the relay's discovery endpoint, or the same
/// browser socket under the relay when the driver was given a socket URL.
pub(crate) fn relay_value(relay_endpoint: &str, upstream: &Upstream) -> String {
    match upstream.browser_path() {
        Some(path) => {
            let under = relay_endpoint
                .strip_prefix("http://")
                .unwrap_or(relay_endpoint);
            format!("ws://{under}{path}")
        }
        None => relay_endpoint.to_owned(),
    }
}

/// Puts the protocol relay between this server and its browser, when the server has protocol
/// protection. The relay serves on its own thread for the life of the process.
pub(crate) fn manage(
    args: &RelayArgs,
    launch: &mut Launch,
    inherited: &BTreeMap<String, String>,
    cwd: &Path,
) -> Result<Managed, String> {
    let switch = inherited.get(BROWSER_RELAY_ENV).map(String::as_str);
    if let Some(driver) = started_driver(&args.command, &args.args) {
        if turned_off(switch) {
            return Ok(Managed::default());
        }
        let coverage = Coverage::Started(driver.package());
        let environment =
            crate::mcp_relay_started_browser::browser_environment(&launch.launch_env, inherited);
        // Page loads are decided on the driver's own server, as it is configured.
        let server = DriverServer {
            args: args.clone(),
            launch: launch.clone(),
        };
        let mut browser = None;
        let mut closer = None;
        let started = start_for_driver(driver, args, launch, |options| {
            let prepared = Arc::new(GuardBrowser::prepare(&args.guard_home, &environment)?);
            browser = Some(prepared.clone());
            let relay = Relay::bind_started(prepared as Arc<dyn StartedBrowser>)
                .map_err(|_| "the relay cannot listen")?;
            closer = Some(relay.closer());
            serve_relay(relay, &options, coverage, Some(server), inherited, cwd)
        });
        crate::browser_turn::desk()
            .note_window(crate::mcp_relay_started_browser::has_display(&environment));
        return Ok(Managed {
            coverage: if started { coverage } else { Coverage::None },
            browser: browser.filter(|_| started),
            relay: closer.filter(|_| started),
        });
    }
    let mut closer = None;
    let named = manage_with(args, launch, inherited, |options, upstream| {
        let relay = Relay::bind(RelayConfig {
            upstream,
            listen_port: 0,
            upstream_header: None,
        })
        .map_err(|_| "browser relay managed mode cannot listen")?;
        closer = Some(relay.closer());
        serve_relay(relay, &options, Coverage::Named, None, inherited, cwd)
    })?;
    Ok(Managed {
        coverage: if named {
            Coverage::Named
        } else {
            Coverage::None
        },
        browser: None,
        relay: closer.filter(|_| named),
    })
}

/// The relay's options for this server; `None` for an agent the relay does not know.
fn relay_options(args: &RelayArgs, upstream: String) -> Option<Options> {
    let harness = HARNESSES
        .iter()
        .copied()
        .find(|known| *known == args.harness)?;
    Some(Options {
        guard_home: args.guard_home.clone(),
        harness,
        upstream,
        listen_port: 0,
        workspace: args.workspace.clone(),
    })
}

/// Starts the relay for a connected driver's throwaway browser and points the driver at it.
/// `start` answers the endpoint the relay listens on. When it fails the launch is left as it was,
/// so the driver starts its own throwaway browser, and the notice says so. Whether it started one.
pub(crate) fn start_for_driver(
    driver: &Driver,
    args: &RelayArgs,
    launch: &mut Launch,
    start: impl FnOnce(Options) -> Result<String, String>,
) -> bool {
    let started = relay_options(args, STARTED_BROWSER_PATH.to_owned())
        .ok_or_else(|| "it is not available for this agent".to_owned())
        .and_then(start);
    match started {
        Ok(endpoint) => {
            launch.argv.extend(started_flags(driver, &endpoint));
            crate::runtime_output::stderr_line(format_args!(
                "hol-guard mcp-relay: protocol protection is on for {}",
                driver.label
            ));
            true
        }
        Err(reason) => {
            crate::runtime_output::stderr_line(format_args!(
                "hol-guard mcp-relay: protocol protection is off for {}: {reason}. Guard still \
                 decides each browser tool call",
                driver.label
            ));
            false
        }
    }
}

/// The flag that points a driver at the relay. Playwright MCP looks the browser up over HTTP;
/// Chrome DevTools MCP drops the relay's capability path when it does, so it gets the socket.
fn started_flags(driver: &Driver, endpoint: &str) -> [String; 2] {
    if driver.package() == "chrome-devtools-mcp" {
        let address = endpoint.strip_prefix("http://").unwrap_or(endpoint);
        return [
            "--wsEndpoint".to_owned(),
            format!("ws://{address}{STARTED_BROWSER_PATH}"),
        ];
    }
    ["--cdp-endpoint".to_owned(), endpoint.to_owned()]
}

/// `manage` with the relay start passed in: `start` gets the relay's options and upstream and
/// answers the endpoint it listens on. Whether it started one.
pub(crate) fn manage_with(
    args: &RelayArgs,
    launch: &mut Launch,
    inherited: &BTreeMap<String, String>,
    start: impl FnOnce(Options, Upstream) -> Result<String, String>,
) -> Result<bool, String> {
    if !managed_from(inherited.get(BROWSER_RELAY_ENV).map(String::as_str)) {
        return Ok(false);
    }
    let Some(endpoint) = endpoint_arg(&args.args)? else {
        return Ok(false);
    };
    let upstream = Upstream::parse(&endpoint.upstream)
        .map_err(|_| "browser relay managed mode: the endpoint is not a debugging endpoint")?;
    let options = relay_options(args, endpoint.upstream.clone())
        .ok_or("browser relay managed mode is not available for this agent")?;
    let value = relay_value(&start(options, upstream.clone())?, &upstream);
    // argv[0] is the verified executable; the server's arguments follow it.
    launch.argv[endpoint.index + 1] = format!("{}{value}", endpoint.prefix);
    crate::runtime_output::stderr_line(format_args!(
        "hol-guard mcp-relay: browser protocol commands go through the Guard relay"
    ));
    Ok(true)
}

/// Serves the protocol relay for one server on its own thread; the endpoint it listens on.
fn serve_relay(
    relay: Relay,
    options: &Options,
    coverage: Coverage,
    driver: Option<DriverServer>,
    inherited: &BTreeMap<String, String>,
    cwd: &Path,
) -> Result<String, String> {
    let command = std::env::current_exe()
        .map_err(|_| "browser_relay_executable_unavailable")?
        .to_string_lossy()
        .into_owned();
    let relay_args = relay_args(options, command);
    let relay_launch = prepare(&relay_args, inherited, cwd)?;
    let relay = relay.stopped_when(crate::browser_live::relay::stop_check(
        options.guard_home.clone(),
    ));
    // Only a browser Guard started types saved secrets: another one's owner could read them.
    let relay = match coverage {
        Coverage::Started(_) => relay
            .filling(crate::browser_fill_relay::shared().clone())
            .taking_turns(crate::browser_turn::relay().clone()),
        Coverage::None | Coverage::Named => relay,
    };
    let endpoint = relay.endpoint();
    let factory: Arc<DeciderFactory> =
        Arc::new(move || connection_decider(&relay_args, &relay_launch, coverage, driver.clone()));
    std::thread::Builder::new()
        .name("guard-browser-relay-listener".to_owned())
        .spawn(move || {
            if relay.serve(factory).is_err() {
                crate::runtime_output::stderr_line(format_args!(
                    "hol-guard mcp-relay: the browser relay stopped listening"
                ));
            }
        })
        .map_err(|_| "browser relay managed mode cannot start")?;
    Ok(endpoint)
}

#[cfg(test)]
#[path = "mcp_relay_browser_managed_tests.rs"]
mod tests;
