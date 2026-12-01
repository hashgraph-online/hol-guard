//! `runner_authority` kind `qoder_detect`: the config parsing and artifact
//! discovery of the Qoder adapter's `detect`. For the global config directory
//! (`QODER_CONFIG_DIR`, else `~/.qoder`) and then the workspace this lists the
//! `settings.json` hook groups and `mcpServers` registrations, including the
//! project `settings.json` and `settings.local.json` layers Qoder merges.
//! Python keeps the command lookup and the workspace AIBOM extension. Every
//! refusal is a stable code and never a partial inventory.

use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use super::adapter_inventory::{carried, json_payload, Inventory, Request};
use super::pyjson::PyVal;
use super::qoder_hook_config::is_managed;
use super::runner_authority_op::KindResult;
use super::zcode_artifacts::{Fields, Scope};

const HARNESS: &str = "qoder";
const QODER_DIR: &str = ".qoder";

/// The entry's own command and its nested handlers' commands, one per line,
/// leaving out Guard's own managed handlers so they never enter the user hook
/// inventory. An entry with only managed handlers yields `None`.
fn entry_hook_command(entry: &PyVal) -> Option<String> {
    let mut commands: Vec<&str> = Vec::new();
    if let Some(command) = entry.get("command").and_then(PyVal::as_str) {
        if !is_managed(command) {
            commands.push(command);
        }
    }
    for nested in entry
        .get("hooks")
        .and_then(PyVal::as_list)
        .unwrap_or_default()
    {
        if let Some(command) = nested.get("command").and_then(PyVal::as_str) {
            if !is_managed(command) {
                commands.push(command);
            }
        }
    }
    (!commands.is_empty()).then(|| commands.join("\n"))
}

/// The `hooks` groups of one settings payload.
fn hooks(
    inventory: &mut Inventory,
    scope: &Scope<'_>,
    path: &Path,
    payload: &PyVal,
) -> Result<(), &'static str> {
    let Some(hooks) = payload.get("hooks").and_then(PyVal::as_dict) else {
        return Ok(());
    };
    for (event, entries) in hooks {
        let Some(entries) = entries.as_list() else {
            continue;
        };
        let id_event = event.to_lowercase();
        for (index, entry) in entries.iter().enumerate() {
            if entry.as_dict().is_none() {
                continue;
            }
            let Some(command) = entry_hook_command(entry) else {
                continue;
            };
            let mut metadata = Map::new();
            metadata.insert("event".to_owned(), json!(event));
            metadata.insert("hook_config".to_owned(), carried(entry)?);
            inventory.artifacts.push(scope.wire(
                format!("{HARNESS}:{}:hook:{id_event}:{index}", scope.scope),
                event,
                "hook",
                path,
                Fields {
                    command: Some(command.as_str()),
                    ..Fields::default()
                },
                metadata,
            ));
        }
    }
    Ok(())
}

/// The `mcpServers` of one settings payload.
fn mcp_servers(
    inventory: &mut Inventory,
    scope: &Scope<'_>,
    path: &Path,
    payload: &PyVal,
) -> Result<(), &'static str> {
    let Some(servers) = payload.get("mcpServers").and_then(PyVal::as_dict) else {
        return Ok(());
    };
    for (name, config) in servers {
        if config.as_dict().is_none() {
            continue;
        }
        let command = config.get("command").and_then(PyVal::as_str);
        let url = config.get("url").and_then(PyVal::as_str);
        if command.is_none() && url.is_none() {
            continue;
        }
        let args = config
            .get("args")
            .and_then(PyVal::as_list)
            .map(|items| items.iter().filter_map(PyVal::scalar_text).collect())
            .unwrap_or_default();
        inventory.artifacts.push(scope.wire(
            format!("{HARNESS}:{}:mcp:{name}", scope.scope),
            name,
            "mcp_server",
            path,
            Fields {
                command,
                args,
                url,
                transport: Some(if url.is_some() { "http" } else { "stdio" }),
                publisher: None,
            },
            Map::new(),
        ));
    }
    Ok(())
}

/// One settings file's hook groups and MCP servers, when it holds an object.
fn settings(inventory: &mut Inventory, scope: &Scope<'_>, path: &Path) -> Result<(), &'static str> {
    if !inventory.is_file(path)? {
        return Ok(());
    }
    let payload = json_payload(&inventory.fs(path))?;
    if !payload.truthy() {
        return Ok(());
    }
    inventory.push_found(path);
    hooks(inventory, scope, path, &payload)?;
    mcp_servers(inventory, scope, path, &payload)?;
    Ok(())
}

pub(crate) fn detect(args: &Value) -> KindResult {
    let request = Request::parse(args, HARNESS)?;
    let mut inventory = Inventory::new(&request);
    let config_dir = match args.get("config_dir").and_then(Value::as_str) {
        Some(dir) if !dir.contains('\0') => PathBuf::from(dir),
        _ => request.home.join(QODER_DIR),
    };
    let global = config_dir.join("settings.json");
    let scope = Scope {
        harness: HARNESS,
        scope: inventory.scope_for(&global),
    };
    settings(&mut inventory, &scope, &global)?;
    if let Some(workspace) = &request.workspace {
        let project = workspace.join(QODER_DIR);
        let scope = Scope {
            harness: HARNESS,
            scope: "project",
        };
        for name in ["settings.json", "settings.local.json"] {
            settings(&mut inventory, &scope, &project.join(name))?;
        }
    }
    inventory.finish()
}
