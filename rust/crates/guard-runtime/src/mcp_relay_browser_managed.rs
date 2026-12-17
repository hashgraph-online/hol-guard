//! Managed mode for a browser MCP server (BP-T085): the MCP relay starts the protocol relay in
//! process and hands the driver the relay's endpoint in place of the browser's, so every protocol
//! command the driver sends is decided by Guard as well as every tool call.
//!
//! Managed mode is opt-in: `HOL_GUARD_BROWSER_RELAY=managed` in the server's environment. With it
//! on, a launch whose endpoint flag cannot be pointed at the relay is refused rather than started
//! unmanaged. Only the spawned argument list changes: the server's identity, its approvals and its
//! launch check still use the configured arguments. The relay's endpoint carries its capability, so
//! it is never printed or logged; a different-user peer is refused by the relay's peer check even
//! if it reads the argument.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use guard_browser_relay::serve::{DeciderFactory, Relay, RelayConfig};
use guard_browser_relay::upstream::Upstream;

use crate::browser_relay_cli::{connection_decider, relay_args, Options, HARNESSES};
use crate::mcp_relay_args::RelayArgs;
use crate::mcp_relay_launch::{prepare, Launch};

/// The opt-in switch, read from the relay's own environment.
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

/// Points the launch's endpoint argument at a relay started for this server, when managed mode is
/// on. The relay serves on its own thread for the life of the process. Whether it started one.
pub(crate) fn manage(
    args: &RelayArgs,
    launch: &mut Launch,
    inherited: &BTreeMap<String, String>,
    cwd: &Path,
) -> Result<bool, String> {
    manage_with(args, launch, inherited, |options, upstream| {
        start_relay(options, upstream, inherited, cwd)
    })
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
    let harness = HARNESSES
        .iter()
        .copied()
        .find(|known| *known == args.harness)
        .ok_or("browser relay managed mode is not available for this agent")?;
    let options = Options {
        guard_home: args.guard_home.clone(),
        harness,
        upstream: endpoint.upstream.clone(),
        listen_port: 0,
        workspace: args.workspace.clone(),
    };
    let value = relay_value(&start(options, upstream.clone())?, &upstream);
    // argv[0] is the verified executable; the server's arguments follow it.
    launch.argv[endpoint.index + 1] = format!("{}{value}", endpoint.prefix);
    crate::runtime_output::stderr_line(format_args!(
        "hol-guard mcp-relay: browser protocol commands go through the Guard relay"
    ));
    Ok(true)
}

/// Starts the protocol relay for one server on its own thread; the endpoint it listens on.
fn start_relay(
    options: Options,
    upstream: Upstream,
    inherited: &BTreeMap<String, String>,
    cwd: &Path,
) -> Result<String, String> {
    let command = std::env::current_exe()
        .map_err(|_| "browser_relay_executable_unavailable")?
        .to_string_lossy()
        .into_owned();
    let relay_args = relay_args(&options, command);
    let relay_launch = prepare(&relay_args, inherited, cwd)?;
    let relay = Relay::bind(RelayConfig {
        upstream,
        listen_port: 0,
        upstream_header: None,
    })
    .map_err(|_| "browser relay managed mode cannot listen")?;
    let endpoint = relay.endpoint();
    let factory: Arc<DeciderFactory> =
        Arc::new(move || connection_decider(&relay_args, &relay_launch, true));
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
