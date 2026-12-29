//! The browser action one harness hook call carries (BP-T025).
//!
//! Harness built-in browser tools (`browser`, `browser_action`, `open_url`, `visit_url`) and MCP
//! browser tools go through the same driver matcher as any other browser call, so one hook payload
//! yields a [`BrowserActionV2`] when a profile names the tool. The envelope is unchanged: these
//! built-ins stay `network_request` with their hosts, which is the fallback when no profile matches
//! or the profile does not list the call's action.

use guard_contracts::{BrowserMcpArtifactV1, BrowserVerbV1, McpToolPolicyRequestV1};
use serde_json::{json, Map, Value};

use crate::browser_action_project::{
    project_screened_browser_action, BrowserProjection, BrowserProjectionContext,
};
use crate::browser_driver_match::{match_browser_driver, BrowserToolCallIdentity};
use crate::browser_first_party_drivers::first_party_browser_drivers;
use crate::browser_launch_args::debugging_or_shared_launch;
use crate::hook_adapter_envelope::{canonical_harness, EnvelopeRequest};
use crate::hook_adapter_envelope_text::{
    mcp_details, payload_with_default_event, tool_call_from_payload, tool_input_from_payload,
    tool_name_from_payload,
};
use crate::hook_adapter_prepare::{prepare_payload, string_value, AdapterError};
use crate::hook_adapter_pytext::{py_lower, py_strip};
use crate::hook_adapter_value::OValue;
use crate::mcp_tool_policy::evaluate_tool_policy;

/// The browser projection for one hook payload: `None` when no driver profile names the tool,
/// otherwise the classified action or the reason the profile could not classify it.
pub fn hook_browser_action(
    request: &EnvelopeRequest<'_>,
) -> Result<Option<BrowserProjection>, AdapterError> {
    Ok(hook_browser_call(request)?.map(|call| call.projection))
}

/// One hook payload's browser call: the projection, the MCP names it was matched under and the
/// tool's own arguments.
struct HookBrowserCall {
    projection: BrowserProjection,
    mcp_server: Option<String>,
    mcp_tool: Option<String>,
    arguments: Map<String, Value>,
    /// The packages the matched driver profile names.
    driver_packages: Vec<String>,
    /// Cursor's `beforeMCPExecution` names no server, only the command that launches it, and the
    /// package that command runs.
    launch: Option<(String, String)>,
}

/// How the launch lookup finds a browser MCP server in the harness's own configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchLookup<'a> {
    /// The server name the call carries. Oh My Pi's flattened names give the server as the
    /// matched driver profile spells it; the harness's configuration may spell its dashes as
    /// underscores.
    Server(&'a str),
    /// The launch command Cursor reports in place of a server name.
    Command(&'a str),
}

/// Launchers whose first plain word is the package the server runs.
const LAUNCHERS: [&str; 3] = ["npx", "bunx", "pnpx"];
/// Launcher options that change nothing about which package runs.
const LAUNCHER_OPTIONS: [&str; 3] = ["-y", "--yes", "--quiet"];

/// One configured launch of an MCP server: the package it runs and the arguments that package
/// receives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerLaunch {
    pub package: String,
    /// The version, range or tag a launcher was given, when it names one.
    pub version: Option<String>,
    pub args: Vec<String>,
}

/// The package a configured MCP launch runs. A launcher (`npx -y @scope/name@1 --flag`) runs the
/// package its first plain word names; a bare executable name (`chrome-devtools-mcp --flag`) is
/// the package that installed it. A path-qualified executable, a wrapper script, a launcher option
/// that picks another package, and a spec that is a path, URL or git source name no package, so
/// the hook cannot tie the launch to a driver profile.
pub fn server_launch(command: &str, args: &[String]) -> Option<ServerLaunch> {
    let command = command.trim();
    let program = command.rsplit(['/', '\\']).next()?;
    // Windows spells the ending either way: its own list of them says `.CMD`.
    let program = match program.rsplit_once('.') {
        Some((name, end)) if ["cmd", "exe"].iter().any(|it| end.eq_ignore_ascii_case(it)) => name,
        _ => program,
    };
    if !LAUNCHERS.contains(&program) {
        let bare = !command.contains(['/', '\\']) && !program.is_empty();
        return bare.then(|| ServerLaunch {
            package: program.to_owned(),
            version: None,
            args: args.to_vec(),
        });
    }
    let mut words = args.iter();
    let spec = loop {
        let word = words.next()?;
        if LAUNCHER_OPTIONS.contains(&word.as_str()) {
            continue;
        }
        if word.starts_with('-') {
            return None;
        }
        break word;
    };
    if spec.starts_with('.') || spec.contains(':') || spec.contains('\\') {
        return None;
    }
    let version_at = spec
        .char_indices()
        .skip(1)
        .find_map(|(index, ch)| (ch == '@').then_some(index));
    let package = version_at.map_or(spec.as_str(), |index| &spec[..index]);
    let unscoped_path = !package.starts_with('@') && package.contains('/');
    if package.is_empty() || unscoped_path {
        return None;
    }
    // Only a registry version, range or tag. `@./dir`, `@~/dir`, `@/abs`, `@owner/repo` and
    // `@git+...` name a local folder or another source the hook cannot see into.
    if let Some(index) = version_at {
        if !registry_version(&spec[index + 1..]) {
            return None;
        }
    }
    Some(ServerLaunch {
        package: package.to_owned(),
        version: version_at.map(|index| spec[index + 1..].to_owned()),
        args: words.cloned().collect(),
    })
}

/// A version, range or dist-tag after a package's `@` (`0.0.86`, `^0.0.80`, `~0.0.80`, `latest`):
/// no path or source separator, and no leading `.`. A `~/dir` home path has a `/`.
fn registry_version(version: &str) -> bool {
    !version.is_empty() && !version.starts_with('.') && !version.contains(['/', ':', '\\'])
}

/// BP-T163: whether one hook payload is a routine browser MCP call the shipped browser policy
/// runs with no review, as the relay decides it.
///
/// A first-party driver profile must name the server and list the tool, the projected verb must
/// be one that only moves, reads or looks at a page (navigate, read, click, scroll, screenshot)
/// with no sensitive surface and no raw protocol command, and the shipped browser policy must
/// answer `allow` or `warn` under a fresh Guard home's settings. Anything else, including a call
/// the profile cannot classify, a click on a page the hook cannot name, a `javascript:`
/// navigation or Guard's own approval center, is `false` and keeps the ordinary MCP review.
///
/// The hook payload never says how the server was launched, and the relay decides with the
/// launch in hand. `launches` names every launch the harness's own MCP configuration declares for
/// the server, or `None` when the caller cannot establish them. `None`, no launch, or a launch
/// whose package the matched driver profile does not name keeps the review, so a wrapper the
/// hook cannot see into is never routine. The arguments reach the policy as the relay's do, so a
/// shared-profile or remote-debugging launch keeps it as well.
pub fn hook_browser_routine(
    request: &EnvelopeRequest<'_>,
    launches: impl FnOnce(LaunchLookup<'_>) -> Option<Vec<ServerLaunch>>,
) -> Result<bool, AdapterError> {
    let Some(call) = hook_browser_call(request)? else {
        return Ok(false);
    };
    let Some(tool) = call.mcp_tool.clone() else {
        return Ok(false);
    };
    let (server, lookup, launched_package) = match (&call.mcp_server, &call.launch) {
        (Some(server), _) => (server.clone(), LaunchLookup::Server(server), None),
        (None, Some((command, package))) => (
            package.clone(),
            LaunchLookup::Command(command),
            Some(package),
        ),
        (None, None) => return Ok(false),
    };
    let BrowserProjection::Classified(action) = &call.projection else {
        return Ok(false);
    };
    let routine_verb = matches!(
        action.verb,
        BrowserVerbV1::Navigate
            | BrowserVerbV1::Read
            | BrowserVerbV1::Click
            | BrowserVerbV1::Scroll
            | BrowserVerbV1::Screenshot
    );
    if !routine_verb || !action.sensitive_surface_flags.is_empty() || action.cdp.is_some() {
        return Ok(false);
    }
    let Some(args) = driver_launch_args(&call, launches(lookup)) else {
        return Ok(false);
    };
    if debugging_or_shared_launch(args.iter().map(String::as_str)) {
        return Ok(false);
    }
    let mut metadata = Map::new();
    metadata.insert("args".to_owned(), json!(args));
    metadata.insert("server_name".to_owned(), json!(server));
    metadata.insert("mcp_tool_identity".to_owned(), json!({"tool_name": tool}));
    if let Some(package) = launched_package {
        metadata.insert(
            "mcp_server_identity".to_owned(),
            json!({ "package_name": package }),
        );
    }
    let harness = canonical_harness(request.harness).unwrap_or("unknown");
    let policy = evaluate_tool_policy(&McpToolPolicyRequestV1 {
        artifact: BrowserMcpArtifactV1 {
            name: format!("{server}:{tool}"),
            command: Some(tool.clone()),
            metadata,
        },
        arguments: Value::Object(call.arguments.clone()),
        config: fresh_home_config(),
        harness: harness.to_owned(),
        artifact_id: format!("{server}:{tool}"),
        publisher: None,
    });
    // A fresh home's `warn` default turns the routine `allow` into `warn`, which runs the call
    // with no card; `review` and `block` do not.
    Ok(policy.is_ok_and(|policy| matches!(policy.action.as_str(), "allow" | "warn")))
}

/// The launch arguments of a hook browser call's server, as the harness's own MCP configuration
/// declares it (BP-T163). `None` when no driver profile names the call, the call names neither a
/// server nor a launch command, or [`driver_launch_args`] finds no launch it can tie to the
/// matched profile. The caller reads the browser profile from these arguments as the relay reads
/// it from the launch in hand.
pub fn hook_browser_launch_args(
    request: &EnvelopeRequest<'_>,
    launches: impl FnOnce(LaunchLookup<'_>) -> Option<Vec<ServerLaunch>>,
) -> Result<Option<Vec<String>>, AdapterError> {
    let Some(call) = hook_browser_call(request)? else {
        return Ok(None);
    };
    let lookup = match (&call.mcp_server, &call.launch) {
        (Some(server), _) => LaunchLookup::Server(server),
        (None, Some((command, _))) => LaunchLookup::Command(command),
        (None, None) => return Ok(None),
    };
    Ok(driver_launch_args(&call, launches(lookup)))
}

/// Every declared launch's arguments, in order, when there is at least one and each runs a
/// package the matched driver profile names. A wrapper, a path-qualified executable or another
/// package is a launch the hook cannot see into, so it yields `None`.
fn driver_launch_args(
    call: &HookBrowserCall,
    launches: Option<Vec<ServerLaunch>>,
) -> Option<Vec<String>> {
    let launches = launches?;
    let named_package = |launch: &ServerLaunch| call.driver_packages.contains(&launch.package);
    if launches.is_empty() || !launches.iter().all(named_package) {
        return None;
    }
    Some(
        launches
            .into_iter()
            .flat_map(|launch| launch.args)
            .collect(),
    )
}

/// The settings a fresh Guard home starts with (`GuardConfig` defaults), as `browser explain`
/// evaluates a call: prompt mode, the balanced level and a `warn` default action.
fn fresh_home_config() -> Map<String, Value> {
    let mut config = Map::new();
    config.insert("mode".to_owned(), json!("prompt"));
    config.insert("security_level".to_owned(), json!("balanced"));
    config.insert("default_action".to_owned(), json!("warn"));
    config
}

fn hook_browser_call(
    request: &EnvelopeRequest<'_>,
) -> Result<Option<HookBrowserCall>, AdapterError> {
    let Some(canonical) = canonical_harness(request.harness) else {
        return Err(AdapterError::UnsupportedHarness(request.harness.to_owned()));
    };
    let payload = payload_with_default_event(request.payload, request.event_name);
    let prepared = prepare_payload(canonical, &payload, request.devin_project_dir)?;
    let explicit_tool = tool_name_from_payload(&prepared);
    let (call_name, call_input) =
        tool_call_from_payload(prepared.get("toolCalls"), explicit_tool.as_deref())?;
    let tool_name = explicit_tool.or(call_name);
    let mut tool_input = tool_input_from_payload(&prepared)?;
    if tool_input.is_empty() {
        if let Some(call_input) = call_input {
            tool_input = call_input;
        }
    }
    // Cline renames its network tools to `network_request` and keeps the original name beside
    // the input. Its MCP calls already carry their `mcp__server__tool` name.
    let harness_tool = if canonical == "cline" && tool_name.as_deref() == Some("network_request") {
        string_value(tool_input.get("cline_tool_name"))
    } else {
        tool_name
    };
    let Some(harness_tool) = harness_tool else {
        return Ok(None);
    };
    let harness_tool_name = py_lower(py_strip(&harness_tool));
    let (mut mcp_server, mut mcp_tool) = mcp_details(&prepared, Some(&harness_tool));
    let mut launch = None;
    if mcp_server.is_none() && canonical == "omp" {
        if let Some((server, tool)) = harness_tool.strip_prefix("mcp__").and_then(omp_flattened) {
            mcp_server = Some(server);
            mcp_tool = Some(tool);
        }
    }
    if mcp_server.is_none() && canonical == "cursor" {
        launch = cursor_launch(&prepared);
        if launch.is_some() {
            mcp_tool = Some(py_strip(&harness_tool).to_owned());
        }
    }
    let call = BrowserToolCallIdentity {
        harness_tool_name: &harness_tool_name,
        mcp_server_name: mcp_server.as_deref(),
        mcp_tool_name: mcp_tool.as_deref(),
        package: launch.as_ref().map(|(_, package)| package.as_str()),
    };
    let Some(matched) = match_browser_driver(first_party_browser_drivers(), &call) else {
        return Ok(None);
    };
    // A Cline MCP call wraps the tool's own arguments in `arguments`.
    let arguments = match tool_input.get("arguments") {
        Some(OValue::Map(inner)) if canonical == "cline" && mcp_server.is_some() => inner.clone(),
        _ => tool_input,
    };
    let Value::Object(mut arguments) = plain_json(&OValue::Map(arguments)) else {
        return Ok(None);
    };
    // Cursor's prepared input repeats the launch command and URL beside the tool's arguments.
    if launch.is_some() {
        for key in ["command", "url"] {
            if arguments.get(key).and_then(Value::as_str) == prepared.get_str(key).map(py_strip) {
                arguments.remove(key);
            }
        }
    }
    let projection = project_screened_browser_action(
        &matched,
        &arguments,
        &Map::new(),
        &BrowserProjectionContext::default(),
    );
    let driver_packages = matched.driver.matches.packages.clone();
    Ok(Some(HookBrowserCall {
        projection,
        mcp_server,
        mcp_tool,
        arguments,
        driver_packages,
        launch,
    }))
}

/// Oh My Pi's flattened `mcp__<server>_<tool>`, whose server has its dashes turned into
/// underscores: the first split whose server a first-party driver profile names, compared the
/// same way, and whose tool that profile lists. The server comes back as the profile spells it.
fn omp_flattened(rest: &str) -> Option<(String, String)> {
    rest.match_indices('_').find_map(|(index, _)| {
        let (token, tool) = (&rest[..index], &rest[index + 1..]);
        if token.is_empty() || tool.is_empty() {
            return None;
        }
        first_party_browser_drivers().iter().find_map(|driver| {
            let server = driver
                .matches
                .mcp_server_names
                .iter()
                .find(|name| name.replace('-', "_") == token)?;
            driver
                .tools
                .contains_key(tool)
                .then(|| (server.clone(), tool.to_owned()))
        })
    })
}

/// Cursor's `beforeMCPExecution` launch command and the package it runs. A call reached by URL,
/// or a command that names no package (`server_launch`), has none. A server Guard's installer
/// wrapped in its relay runs the package the relay launches; the command stays as Cursor reported
/// it, so the launch lookup finds the configured entry and checks the wrapper itself.
fn cursor_launch(prepared: &crate::hook_adapter_value::OMap) -> Option<(String, String)> {
    if prepared.get_str("cursor_source_hook_event") != Some("beforeMCPExecution")
        || string_value(prepared.get("url")).is_some()
    {
        return None;
    }
    let command = string_value(prepared.get("command"))?;
    let launched = crate::browser_hook_mcp::relayed_launch(&command);
    let mut words = launched.as_deref().unwrap_or(&command).split_whitespace();
    let program = words.next()?;
    let args: Vec<String> = words.map(str::to_owned).collect();
    let launch = server_launch(program, &args)?;
    Some((command, launch.package))
}

/// Plain JSON for a hook value. `OValue::to_wire` is the tagged-array form the Python bridge reads,
/// which the profile pointers cannot walk.
pub(crate) fn plain_json(value: &OValue) -> Value {
    match value {
        OValue::Null => Value::Null,
        OValue::Bool(flag) => Value::Bool(*flag),
        OValue::Int(token) | OValue::Float(token) => token
            .parse::<serde_json::Number>()
            .map(Value::Number)
            .unwrap_or(Value::Null),
        OValue::Str(text) => Value::String(text.clone()),
        OValue::List(items) => Value::Array(items.iter().map(plain_json).collect()),
        OValue::Map(map) => Value::Object(
            map.iter()
                .map(|(key, item)| (key.to_owned(), plain_json(item)))
                .collect(),
        ),
    }
}
