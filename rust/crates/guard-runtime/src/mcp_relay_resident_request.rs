//! The session facts and the per-call `mcp_relay_decide` request.

use std::ffi::OsString;
use std::path::PathBuf;

use guard_command::browser_mcp_intent::classify_operation;
use guard_command::browser_relay_action::{RELAY_SERVER_NAME, RELAY_TOOL};
use guard_command::mcp_decision::{build_configured_environment_hash, build_mcp_server_identity};
use guard_contracts::{McpToolArgumentsV1, McpToolCallServerIdentityV1};
use serde_json::{json, Map, Value};

use super::python_wire::python_canonical;
use super::{ProcessFacts, RelayFacts};
use crate::mcp_relay_args::RelayArgs;
use crate::mcp_relay_catalog::{CatalogSnapshot, RelayCatalog};
use crate::mcp_relay_launch::Launch;

/// The session facts, or `None` when the proxy could not have built them as
/// the relay sees them.
pub(super) fn relay_facts(
    args: &RelayArgs,
    launch: &Launch,
    process: &ProcessFacts,
) -> Option<RelayFacts> {
    let guard_home = utf8(std::fs::canonicalize(&args.guard_home).ok()?)?;
    let workspace = match &args.workspace {
        Some(workspace) => Some(workspace.to_str()?.to_owned()),
        None => None,
    };
    // `_normalized_tool_call_workspace(workspace_dir or Path.cwd())`.
    let anchor = args.workspace.clone().or_else(|| process.cwd.clone())?;
    let hash_workspace = crate::mcp_relay_ready::settled_directory(anchor.to_str()?).ok()?;
    let launch_env: Map<String, Value> = launch
        .launch_env
        .iter()
        .map(|(key, value)| (key.clone(), Value::String(value.clone())))
        .collect();
    let keys = &args.server_env_keys;
    let configured: Map<String, Value> = keys
        .iter()
        .filter_map(|key| Some((key.clone(), launch_env.get(key)?.clone())))
        .collect();
    let mut command = vec![Value::String(args.command.clone())];
    command.extend(args.args.iter().cloned().map(Value::String));
    let mut fingerprint = Map::new();
    fingerprint.insert("command".to_owned(), Value::Array(command));
    fingerprint.insert(
        "configured_env_values_hash".to_owned(),
        Value::String(build_configured_environment_hash(
            Some(&launch_env),
            Some(keys.as_slice()),
        )),
    );
    fingerprint.insert(
        "transport".to_owned(),
        Value::String(args.transport.clone()),
    );
    fingerprint.insert(
        "resolved_executable".to_owned(),
        resolved_executable(args, &launch.identity)?,
    );
    let identity = build_mcp_server_identity(
        &args.config_path,
        &args.command,
        &args.args,
        &args.transport,
        Some(&configured),
        keys,
    );
    let server_identity = serde_json::to_value(McpToolCallServerIdentityV1 {
        config_path: identity.config_path,
        command: identity.command,
        args_hash: identity.args_hash,
        package_name: identity.package_name,
        package_version: identity.package_version,
        package_source: identity.package_source,
        transport: identity.transport,
        env_keys: identity.env_keys,
        env_values_hash: identity.env_values_hash,
        identity_hash: identity.identity_hash,
    })
    .ok()?;
    let browser_stops =
        crate::browser_live::relay::stops_at_start(std::path::Path::new(&guard_home));
    Some(RelayFacts {
        guard_home,
        workspace,
        hash_workspace,
        harness: args.harness.to_owned(),
        server_name: args.server_name.clone(),
        source_scope: args.source_scope.clone(),
        config_path: args.config_path.clone(),
        transport: args.transport.clone(),
        server_id: args.server_id.clone(),
        fingerprint,
        server_identity,
        launcher_path: launcher_path(process)?,
        path: match &process.path {
            Some(path) => Some(path.to_str()?.to_owned()),
            None => None,
        },
        launcher_home: launcher_home(process.home.as_ref()?)?,
        // `str(Path.cwd())`, which the queue write and the approval read-back
        // both carry. A path this process cannot name stays unset, exactly as
        // the proxy leaves it when `os.getcwd()` fails.
        cwd: process
            .cwd
            .as_ref()
            .and_then(|cwd| cwd.to_str())
            .map(str::to_owned),
        // A failed draw leaves the session unset: the resident then counts
        // this relay's calls from zero, which can only add reviews.
        noise_session: noise_session(),
        browser_stops,
    })
}

fn utf8(path: PathBuf) -> Option<String> {
    path.into_os_string().into_string().ok()
}

/// `_resolved_executable_identity`: the executable binding plus the command,
/// the launch directory and the entrypoint.
fn resolved_executable(args: &RelayArgs, identity: &Value) -> Option<Value> {
    let mut resolved = identity
        .get("executable")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    resolved.insert("command".to_owned(), Value::String(args.command.clone()));
    resolved.insert("launch_cwd".to_owned(), identity.get("launch_cwd")?.clone());
    resolved.insert("entrypoint".to_owned(), identity.get("entrypoint")?.clone());
    Some(Value::Object(resolved))
}

/// `_caller_launcher_path(os.environ.get("PATH"))`: relative entries are
/// anchored to the working directory. `Some(None)` is an unset `PATH`.
#[cfg(not(windows))]
pub(super) fn launcher_path(process: &ProcessFacts) -> Option<Option<String>> {
    let Some(path) = process.path.as_ref() else {
        return Some(None);
    };
    let path = path.to_str()?;
    let parts: Vec<&str> = path.split(':').collect();
    if parts
        .iter()
        .all(|part| part.is_empty() || part.starts_with('/'))
    {
        return Some(Some(path.to_owned()));
    }
    let cwd = process.cwd.as_ref()?.to_str()?;
    let anchored: Vec<String> = parts
        .iter()
        .map(|part| {
            if part.is_empty() || part.starts_with('/') {
                (*part).to_owned()
            } else if cwd.ends_with('/') {
                format!("{cwd}{part}")
            } else {
                format!("{cwd}/{part}")
            }
        })
        .collect();
    Some(Some(anchored.join(":")))
}

/// Windows follows the legacy proxy's os.pathsep/ntpath rules. Entries
/// that carry a drive but not its root, or a root but no drive, depend on
/// per-drive process state and can differ across Python versions; refuse
/// them rather than manufacturing an identity for a different launcher.
#[cfg(windows)]
pub(super) fn launcher_path(process: &ProcessFacts) -> Option<Option<String>> {
    use std::path::{Component, Path};

    let Some(path) = process.path.as_ref() else {
        return Some(None);
    };
    let path = path.to_str()?;
    if path.contains('\0') {
        return None;
    }
    let mut anchored = Vec::new();
    for part in path.split(';') {
        let entry = Path::new(part);
        if part.is_empty() || entry.is_absolute() {
            anchored.push(part.to_owned());
            continue;
        }
        if entry.has_root() || matches!(entry.components().next(), Some(Component::Prefix(_))) {
            return None;
        }
        let cwd = process.cwd.as_ref()?;
        if !cwd.is_absolute() {
            return None;
        }
        // ntpath.join does not resolve or normalize relative pieces: retain
        // their spelling exactly, including mixed separators and "..".
        let cwd = cwd.to_str()?;
        anchored.push(if cwd.ends_with(['\\', '/']) {
            format!("{cwd}{part}")
        } else {
            format!(r"{cwd}\{part}")
        });
    }
    Some(Some(anchored.join(";")))
}

#[cfg(all(test, windows))]
#[path = "mcp_relay_resident_path_windows_tests.rs"]
mod windows_path_tests;

/// `os.path.expanduser("~")` with `HOME` set.
pub(super) fn launcher_home(home: &OsString) -> Option<String> {
    let trimmed = home.to_str()?.trim_end_matches('/');
    Some(if trimmed.is_empty() {
        "/".to_owned()
    } else {
        trimmed.to_owned()
    })
}

/// The resident request for one call and the catalog it is decided against,
/// or `None` when the call is not sent. `params` are already
/// `python_canonical`, as the proxy decoded them. The request is handed back
/// as a value, because a package call is decided from this same request sent
/// once more with its evaluation attached (`evaluated_request`).
pub(super) fn decide_request(
    facts: &RelayFacts,
    params: &Map<String, Value>,
    order: Option<&[String]>,
    catalog: &RelayCatalog,
    inline: &Value,
) -> Option<(Value, CatalogSnapshot)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| crate::mcp_relay_servers::sendable_name(name))?;
    let arguments = arguments(params.get("arguments"), order)?;
    let expected = catalog.snapshot();
    if expected.state != "complete" {
        // A saved approval is only reused over a whole listing, so a call decided over any other
        // state asks again; the session's stderr says which state it saw.
        eprintln!(
            "hol-guard mcp-relay: tool list {}: saved approvals are not reused",
            expected.state
        );
    }
    let catalog_fingerprint = expected.fingerprint.clone()?;
    let entry = match catalog.definition(name) {
        None => None,
        Some(Value::Object(definition)) => {
            let mut entry = definition.clone();
            entry.remove("name");
            // The proxy's catalog holds the decoded `tools/list` page.
            let Value::Object(entry) = python_canonical(&Value::Object(entry))? else {
                return None;
            };
            (!entry.is_empty()).then_some(entry)
        }
        Some(_) => return None,
    };
    let mut fingerprint = facts.fingerprint.clone();
    fingerprint.insert(
        "tool_catalog_state".to_owned(),
        Value::String(expected.state.clone()),
    );
    fingerprint.insert(
        "tool_catalog_fingerprint".to_owned(),
        Value::String(catalog_fingerprint),
    );
    let mut request = json!({
        "guard_home": facts.guard_home,
        "workspace": facts.workspace,
        "hash_workspace": facts.hash_workspace,
        "build": {
            "harness": facts.harness,
            "server_name": facts.server_name,
            "tool_name": name,
            "source_scope": facts.source_scope,
            "config_path": facts.config_path,
            "transport": facts.transport,
            "server_id": facts.server_id,
            "server_fingerprint": fingerprint,
            "server_identity": facts.server_identity,
            "provider_catalog_hash": null,
            "tool": {"kind": "catalog", "entry": entry},
        },
        "arguments": serde_json::to_value(arguments).ok()?,
        "launcher_path": facts.launcher_path,
        "path": facts.path,
        "launcher_home": facts.launcher_home,
        "cwd": facts.cwd,
        "catalog_state": expected.state,
        "params": params,
        "inline": inline,
    });
    if provider_catalog_tool(name) {
        // Only a Composio call names the field, so every other request still
        // reads the same to a resident that predates it.
        request
            .as_object_mut()?
            .insert("resident_provider_catalog".to_owned(), Value::Bool(true));
    }
    // BP-T127: only a browser call names the session, so every other request still reads the same
    // to a resident that predates it. A relayed protocol command is a browser call too, and its
    // session is the one its session-site grants name (BP-T065).
    if let Some(session) = facts
        .noise_session
        .as_ref()
        .filter(|_| is_browser_call(name, &facts.server_name))
    {
        let fields = request.as_object_mut()?;
        fields.insert("noise_session".to_owned(), Value::String(session.clone()));
        let stops = facts.browser_stops.or_else(|| {
            crate::browser_live::relay::stops_at_start(std::path::Path::new(&facts.guard_home))
        });
        if let Some(stops) = stops {
            fields.insert("browser_stops".to_owned(), json!(stops));
        }
        // The resident may run with other settings folders than the AI tool that started this
        // relay, whose settings say what a server the user named themselves is (SBP-T002).
        let folders: Map<String, Value> = crate::browser_driver_connect::SETTINGS_VARIABLES
            .iter()
            .filter_map(|name| Some(((*name).to_owned(), json!(std::env::var(name).ok()?))))
            .collect();
        if !folders.is_empty() {
            fields.insert("environment".to_owned(), Value::Object(folders));
        }
    }
    Some((request, expected))
}

/// Whether `name` on `server` is a browser call: a browser MCP tool, or the protocol relay's one
/// tool.
pub(super) fn is_browser_call(name: &str, server: &str) -> bool {
    classify_operation(name, server).is_some()
        || (server == RELAY_SERVER_NAME && name == RELAY_TOOL)
}

/// A random id for this relay's agent session: 128 bits as lowercase hex. The resident counts
/// provider-caused reviews per session under it (`provider_noise_session.rs`), and keeps the
/// session's read list under it (`browser_read_sites.rs`).
///
/// One process relays for one agent session, and its protocol relay decides page loads and
/// commands beside the tool calls, so every part of the process names the same session.
pub(crate) fn noise_session() -> Option<String> {
    static SESSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if let Some(session) = SESSION.get() {
        return Some(session.clone());
    }
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).ok()?;
    Some(SESSION.get_or_init(|| hex::encode(bytes)).clone())
}

/// One decide request as the bytes the resident reads it from.
pub(super) fn decide_payload(request: &Value) -> Option<Vec<u8>> {
    let payload = json!({"operation": "mcp_relay_decide", "request": request});
    serde_json::to_vec(&payload).ok()
}

/// The same decide request again, carrying the evaluation the relay performed
/// and the facts of the process it performed it in.
///
/// Only a package call is sent twice, and only the second send carries these:
/// the execution context the package policy digests is built from the
/// relaying process's own environment (`_environment_facts`), which no other
/// call is decided from.
pub(super) fn evaluated_request(
    request: &Value,
    environment: Map<String, Value>,
    evaluation: Map<String, Value>,
) -> Option<Vec<u8>> {
    let mut request = request.as_object()?.clone();
    request.insert("environment".to_owned(), Value::Object(environment));
    request.insert("package_evaluation".to_owned(), Value::Object(evaluation));
    decide_payload(&Value::Object(request))
}

/// The same decide request again, saying the relay has no evaluation to send.
///
/// The lane decides nothing without one, so the resident answers this with the
/// refusal (`mcp_relay_decide_flow.rs`). The relay keeps its own fail-closed
/// answer, and no later session changes because of it.
pub(super) fn unsettled_payload(request: &Value) -> Option<Vec<u8>> {
    let mut request = request.as_object()?.clone();
    request.insert("package_evaluation_unsettled".to_owned(), Value::Bool(true));
    decide_payload(&Value::Object(request))
}

/// `dict(os.environ)` of the relaying process. A variable this process cannot
/// read as UTF-8 is one the proxy could not have sent either (`json.dumps`
/// raises on a surrogate), so the call is not re-sent at all.
pub(super) fn process_environment() -> Option<Map<String, Value>> {
    std::env::vars_os()
        .map(|(key, value)| {
            Some((
                key.into_string().ok()?,
                Value::String(value.into_string().ok()?),
            ))
        })
        .collect()
}

/// Tools whose identity binds the provider catalog hash, which the relay
/// leaves to the resident: it reads the hash from the store the call is
/// decided against, as the proxy did (`read_mcp_provider_authority_hash`).
pub(super) fn provider_catalog_tool(name: &str) -> bool {
    crate::mcp_relay_servers::composio_tool(name)
}

/// The call arguments as the proxy received them, in host key order.
pub(super) fn arguments(
    value: Option<&Value>,
    order: Option<&[String]>,
) -> Option<McpToolArgumentsV1> {
    let arguments = match value {
        None => McpToolArgumentsV1::Other { value: Value::Null },
        Some(Value::String(text)) => McpToolArgumentsV1::Json { text: text.clone() },
        Some(Value::Object(map)) => {
            let entries = if map.len() < 2 {
                map.iter()
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect()
            } else {
                let order = order.filter(|order| order.len() == map.len())?;
                order
                    .iter()
                    .map(|key| Some((key.clone(), map.get(key)?.clone())))
                    .collect::<Option<Vec<_>>>()?
            };
            McpToolArgumentsV1::Mapping { entries }
        }
        Some(other) => McpToolArgumentsV1::Other {
            value: other.clone(),
        },
    };
    Some(arguments)
}
