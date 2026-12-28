//! BP-T163: a browser MCP call that reaches Guard through a harness hook is
//! decided the way the relay decides it.
//!
//! The relay decides a browser call from its server and tool and from the
//! risk categories of its arguments (`mcp_tool_policy.rs`): Guard's own
//! approval center is blocked, and navigation or inspection, or a routine
//! action on a loopback development origin (D10), is allowed. Every other
//! browser call is reviewed. A harness hook names the same call in its own
//! shape, so this module reads the server, tool and arguments from each shape
//! and answers with the relay's rule:
//!
//! - `mcp__server__tool` (Claude Code, Codex, Z Code, Pi) or `server/tool`;
//! - explicit `mcp_server` and `mcp_tool` fields;
//! - Oh My Pi's flattened `mcp__server_tool`, split at the first underscore
//!   that names a browser server and a browser operation;
//! - Cursor's `beforeMCPExecution`, which names only the bare tool and the
//!   command that launches the server.
//!
//! A call this module cannot read, or whose server is not a browser server,
//! keeps the ordinary MCP review.

use crate::browser_batch::{browser_batch_parts, browser_batch_unread, BrowserBatchPart};
use crate::browser_first_party_drivers::first_party_delegates_task;
use crate::browser_mcp_intent::{browser_risk_facts, is_browser_server};
use crate::mcp_tool_policy::{loopback_dev_quiet_artifact, routine_browser, GUARD_ORIGIN};
use crate::mcp_tool_risk::evaluate_tool_risk;
use guard_contracts::{BrowserMcpArtifactV1, BrowserProfileModeV1};
use serde_json::{json, Map, Value};

/// Launchers whose first plain word is the package a Cursor server runs.
const LAUNCHERS: [&str; 4] = ["npx", "bunx", "pnpx", "uvx"];
/// The file name of Guard's own runtime, which the installer's relay wrapper launches.
const RELAY_PROGRAM: &str = "hol-guard-runtime";

/// One browser MCP call a hook carries.
#[derive(Debug, Clone, PartialEq)]
pub struct HookBrowserMcpCall {
    pub artifact: BrowserMcpArtifactV1,
    pub arguments: Value,
}

impl HookBrowserMcpCall {
    /// The steps of a batched call, each as a call of its own. Empty for any other call and for a
    /// batch Guard cannot read in full ([`Self::batch_unread`]).
    pub fn batch_parts(&self) -> Vec<BrowserBatchPart> {
        let server = self.artifact.metadata.get("server_name");
        server
            .and_then(Value::as_str)
            .zip(self.artifact.command.as_deref())
            .and_then(|(server, tool)| browser_batch_parts(server, tool, &self.arguments))
            .unwrap_or_default()
    }

    /// Whether this call is a batch with steps Guard could not read.
    pub fn batch_unread(&self) -> bool {
        let server = self.artifact.metadata.get("server_name");
        server
            .and_then(Value::as_str)
            .zip(self.artifact.command.as_deref())
            .is_some_and(|(server, tool)| browser_batch_unread(server, tool, &self.arguments))
    }

    /// Whether this call hands an acting task to the tool's own agent (`Delegate`), by the driver's
    /// table. A hook names no launch, so the driver's default browser decides: one that always
    /// attaches to a shared or remote browser does not count (BPN-T041a).
    pub fn delegates_task(&self) -> bool {
        let server = self.artifact.metadata.get("server_name");
        match (
            server.and_then(Value::as_str),
            self.artifact.command.as_deref(),
        ) {
            (Some(server), Some(tool)) => {
                first_party_delegates_task(server, tool, BrowserProfileModeV1::Unknown)
            }
            _ => false,
        }
    }

    /// Whether this call runs a tool the page offers.
    pub fn runs_page_tool(&self) -> bool {
        self.artifact
            .command
            .as_deref()
            .is_some_and(crate::browser_page_tool::is_page_tool)
    }
}

/// What the relay's rule answers for a hook browser call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookBrowserDecision {
    /// A browser action on Guard's own approval center (R-SELF).
    GuardOrigin,
    /// Navigation or inspection, or a routine call on a loopback origin.
    Routine,
    /// Any other browser call: the ordinary review, with its categories.
    Review(Vec<String>),
}

/// The browser MCP call in this hook payload, when it names one.
///
/// A shell call that runs one command of a command-line browser driver is read as the MCP call
/// that does the same (BPN-T087).
pub fn hook_browser_mcp_call(harness: &str, payload: &Value) -> Option<HookBrowserMcpCall> {
    // Cline renames tools and keeps its arguments as strings; the daemon
    // reads its shape, so its calls keep the ordinary review here.
    if harness == "cline" {
        return None;
    }
    let command = crate::browser_cli_driver::as_mcp_payload(payload);
    let root = command.as_ref().unwrap_or(payload).as_object()?;
    let tool_name = text(root, &["tool_name", "toolName"])?;
    let mut arguments = match root.get("tool_input").or_else(|| root.get("toolInput")) {
        None | Some(Value::Null) => Value::Object(Map::new()),
        Some(Value::Object(input)) => Value::Object(input.clone()),
        Some(_) => return None,
    };
    if cursor_mcp_event(harness, root) {
        // Preparing a Cursor call copies its launch command into the arguments; it is not one.
        if let (Value::Object(input), Some(command)) = (&mut arguments, root.get("command")) {
            let launch = command.as_str().map(crate::codex_output_py::py_strip);
            if launch.is_some() && input.get("command").and_then(Value::as_str) == launch {
                input.remove("command");
            }
        }
    }
    let artifact = artifact(harness, root, tool_name)?;
    is_browser_server(&artifact).then_some(HookBrowserMcpCall {
        artifact,
        arguments,
    })
}

/// The relay's rule for one hook browser call (`evaluate_tool_policy`, with
/// no configured override: the hook route's policy floor applies those).
pub fn hook_browser_decision(call: &HookBrowserMcpCall) -> Option<HookBrowserDecision> {
    let categories = evaluate_tool_risk(&call.artifact, &call.arguments).ok()?;
    if categories.iter().any(|category| category == GUARD_ORIGIN) {
        return Some(HookBrowserDecision::GuardOrigin);
    }
    if loopback_dev_quiet_artifact(&call.artifact, &call.arguments, &categories, None)
        || routine_browser(&categories)
    {
        return Some(HookBrowserDecision::Routine);
    }
    Some(HookBrowserDecision::Review(categories))
}

/// The server name a Cursor `beforeMCPExecution` payload implies: the package its launch command
/// runs. Cursor names no server, so a reader of a stored payload (the review card, the browser
/// report) takes the name from here, the way the hook route does.
pub fn cursor_hook_server(harness: &str, payload: &Value) -> Option<String> {
    cursor_launched_package(harness, payload.as_object()?)
}

fn cursor_launched_package(harness: &str, root: &Map<String, Value>) -> Option<String> {
    cursor_mcp_event(harness, root)
        .then(|| launched_package(text(root, &["command"])?))
        .flatten()
}

/// Whether `root` is Cursor's `beforeMCPExecution`, as Cursor sends it or as the hook adapter
/// prepares it: a `PreToolUse` that names `beforeMCPExecution` as its source event.
fn cursor_mcp_event(harness: &str, root: &Map<String, Value>) -> bool {
    const SOURCE: &str = "beforeMCPExecution";
    let field = |key| root.get(key).and_then(Value::as_str);
    harness == "cursor"
        && (field("hook_event_name") == Some(SOURCE)
            || (field("hook_event_name") == Some("PreToolUse")
                && field("cursor_source_hook_event") == Some(SOURCE)))
}

fn artifact(
    harness: &str,
    root: &Map<String, Value>,
    tool_name: &str,
) -> Option<BrowserMcpArtifactV1> {
    if let (Some(server), Some(tool)) = (
        text(root, &["mcp_server", "mcpServer"]),
        text(root, &["mcp_tool", "mcpTool"]),
    ) {
        return Some(named(server, tool));
    }
    if let Some(rest) = tool_name.strip_prefix("mcp__") {
        if let Some((server, tool)) = rest.split_once("__") {
            return (!server.is_empty() && !tool.is_empty()).then(|| named(server, tool));
        }
        return (harness == "omp").then(|| flattened(rest)).flatten();
    }
    if let Some((server, tool)) = tool_name.split_once('/') {
        return (!server.is_empty() && !tool.is_empty()).then(|| named(server, tool));
    }
    if let Some(package) = cursor_launched_package(harness, root) {
        let mut artifact = named(&package, tool_name);
        artifact.metadata.insert(
            "mcp_server_identity".to_owned(),
            json!({ "package_name": package }),
        );
        return Some(artifact);
    }
    None
}

/// Oh My Pi joins the server and tool with one underscore and turns the
/// server's dashes into underscores, so the split is the first one whose
/// server is a browser server and whose tool is a browser operation.
fn flattened(rest: &str) -> Option<BrowserMcpArtifactV1> {
    rest.match_indices('_').find_map(|(index, _)| {
        let (server, tool) = (&rest[..index], &rest[index + 1..]);
        if server.is_empty() || tool.is_empty() {
            return None;
        }
        let candidate = named(server, tool);
        browser_risk_facts(&candidate, &Value::Object(Map::new())).map(|_| candidate)
    })
}

/// The package a launch command runs: `npx -y @scope/name@latest` runs
/// `@scope/name`. The launcher may be named by its path, as Cursor reports a
/// configured absolute command, and read by its file name the way the launch
/// reader (`server_launch`) reads it. Any other command names no package.
fn launched_package(command: &str) -> Option<String> {
    if let Some(wrapped) = relayed_launch(command) {
        return launched_package(&wrapped);
    }
    let mut words = command.split_whitespace();
    let program = words.next()?.rsplit(['/', '\\']).next()?;
    let program = program
        .strip_suffix(".cmd")
        .or_else(|| program.strip_suffix(".exe"))
        .unwrap_or(program);
    if !LAUNCHERS.contains(&program) {
        return None;
    }
    let spec = words.find(|word| !word.starts_with('-'))?;
    let version_at = spec
        .char_indices()
        .skip(1)
        .find_map(|(index, ch)| (ch == '@').then_some(index));
    let name = version_at.map_or(spec, |index| &spec[..index]);
    (!name.is_empty()).then(|| name.to_owned())
}

/// Guard's installer wraps a Cursor server in its own relay
/// (`hol-guard-runtime mcp-relay … guard cursor-mcp-proxy … --command <launcher> --arg=<word>`),
/// and Cursor reports that wrapper as the server's command. The relay runs the launch it names,
/// so the package is read from that launch. Whether the wrapper really is this runtime is checked
/// where the launch is read from the harness configuration (`policy_enforcement_browser_launch.rs`
/// in the runtime); a wrapper that check refuses keeps the shared-profile risk and every review.
pub(crate) fn relayed_launch(command: &str) -> Option<String> {
    let mut launch: Option<&str> = None;
    let mut args = Vec::new();
    for (flag, value) in relay_flags(command)? {
        match flag {
            "--command" => launch = Some(value),
            "--arg" => args.push(value),
            _ => {}
        }
    }
    let launch = launch.filter(|launch| !launch.is_empty())?;
    Some(
        std::iter::once(launch)
            .chain(args)
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// The name Guard's relay gives the server of a Cursor payload whose command is Guard's own
/// wrapper. Cursor names no server, and a command that is not the wrapper has no relay behind it.
pub fn cursor_relay_server(payload: &Value) -> Option<String> {
    let command = text(payload.as_object()?, &["command"])?;
    let mut names = relay_flags(command)?
        .into_iter()
        .filter_map(|(flag, value)| (flag == "--server-name").then_some(value));
    let name = names.next().filter(|name| !name.is_empty())?;
    names.next().is_none().then(|| name.to_owned())
}

/// The flags Guard's installer wrote after the proxy's name in the wrapper it gives Cursor.
fn relay_flags(command: &str) -> Option<Vec<(&str, &str)>> {
    let words: Vec<&str> = command.split_whitespace().collect();
    let program = words.first()?.rsplit(['/', '\\']).next()?;
    let program = program.strip_suffix(".exe").unwrap_or(program);
    if program != RELAY_PROGRAM || words.get(1) != Some(&"mcp-relay") {
        return None;
    }
    let proxy = words
        .windows(2)
        .position(|pair| pair[0] == "guard" && pair[1].ends_with("-mcp-proxy"))?;
    let mut flags = Vec::new();
    let mut rest = words[proxy + 2..].iter();
    while let Some(token) = rest.next() {
        flags.push(match token.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => (flag, value),
            _ if token.starts_with("--") => (*token, *rest.next()?),
            _ => return None,
        });
    }
    Some(flags)
}

/// The artifact the relay builds for the same call
/// (`mcp_tool_call_identity_build.rs`): `server:tool`, with the tool as its
/// command, and its tool identity, so a server registered under a bare name
/// such as `playwright` is read as the relay and `browser explain` read it.
pub(crate) fn named(server: &str, tool: &str) -> BrowserMcpArtifactV1 {
    let mut metadata = Map::new();
    metadata.insert("server_name".to_owned(), Value::String(server.to_owned()));
    metadata.insert("mcp_tool_identity".to_owned(), json!({ "tool_name": tool }));
    BrowserMcpArtifactV1 {
        name: format!("{server}:{tool}"),
        command: Some(tool.to_owned()),
        metadata,
    }
}

fn text<'a>(root: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|key| root.get(*key).and_then(Value::as_str))
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

#[cfg(test)]
#[path = "browser_hook_mcp_tests.rs"]
mod tests;
