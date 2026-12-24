//! `LocalCliGrantDecide` — the native decision for this-device local CLI
//! allow and block grants.
//!
//! Rust derives the CLI identity from the verified launch material, reads the
//! grant, command catalog, per-command states, and observation surface from
//! `guard.db` itself, and composes the result. The caller supplies only the
//! launch material, the action being refined, and the command id it resolved
//! from the command model; none of those can create a grant.

use guard_contracts::{
    LocalCliGrantRequestV1, LocalCliGrantResultV1, LocalCliIdentitySourceV1,
    LOCAL_CLI_GRANT_REQUEST_SCHEMA, LOCAL_CLI_GRANT_RESULT_SCHEMA,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;

use crate::local_store_read::{self, StoreReadError};

const ROOT_COMMAND_ID: &str = "root";
const OTHER_COMMAND_ID: &str = "other";
const PACKAGE_SCRIPT_SURFACE: &str = "package-scripts";
const MAX_COMMAND_ID_BYTES: usize = 256;
const CLI_SURFACE: &str = "cli";
/// Grant capabilities a local CLI connector can hold; a missing row is off.
const CAPABILITIES: [&str; 3] = ["loopback-network", "state-dir-read", "state-dir-write"];

/// Whether `name` is a grant capability this build knows.
pub(crate) fn is_capability(name: &str) -> bool {
    CAPABILITIES.contains(&name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GrantState {
    Allowed,
    Blocked,
    None,
}

impl GrantState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Blocked => "blocked",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommandState {
    Inherit,
    Allow,
    Block,
}

pub(crate) fn evaluate_local_cli_grant_request(
    request: &LocalCliGrantRequestV1,
) -> Result<Vec<u8>, String> {
    let request_sha256 = request_digest(request)?;
    if request.schema != LOCAL_CLI_GRANT_REQUEST_SCHEMA {
        return Err("native_local_cli_grant_schema_mismatch".to_owned());
    }
    let (status, code, payload) = match decide(request) {
        Ok(payload) => ("ok".to_owned(), "ok".to_owned(), Some(payload)),
        Err(code) => ("error".to_owned(), code.to_owned(), None),
    };
    crate::resident_protocol::encode_response(&LocalCliGrantResultV1 {
        schema: LOCAL_CLI_GRANT_RESULT_SCHEMA.to_owned(),
        request_id: request.request_id.clone(),
        request_sha256,
        status,
        code,
        payload,
    })
}

fn request_digest(request: &LocalCliGrantRequestV1) -> Result<String, String> {
    let material = serde_json::to_value(request)
        .map_err(|_| "native_local_cli_grant_request_invalid".to_owned())?;
    let mut bytes = Vec::new();
    crate::context_digest_json::write_canonical_json_with_limit(&material, &mut bytes, usize::MAX)
        .map_err(|_| "native_local_cli_grant_request_invalid".to_owned())?;
    Ok(format!(
        "sha256:{}",
        guard_policy_snapshot::digest_bytes(&bytes)
    ))
}

fn decide(request: &LocalCliGrantRequestV1) -> Result<Value, &'static str> {
    let store_path = local_store_read::require_store_path(&request.store_path, &request.guard_home)
        .map_err(store_error)?;
    if let Some(id) = request.command_id.as_deref() {
        if id.is_empty() || id.len() > MAX_COMMAND_ID_BYTES || !id.is_ascii() {
            return Err("native_local_cli_grant_command_invalid");
        }
    }
    if request.options.len() > MAX_OPTIONS
        || request.options.iter().any(|option| {
            option.is_empty() || option.len() > MAX_COMMAND_ID_BYTES || !option.is_ascii()
        })
    {
        return Err("native_local_cli_grant_command_invalid");
    }
    let Some(identity) = crate::context_digest_local_cli::local_cli_identity(&request.source)
        .map_err(|_| "native_local_cli_grant_identity_invalid")?
    else {
        return Ok(outcome(GrantState::None, None, None, Vec::new()));
    };
    let reply = |state, capabilities| {
        outcome(
            state,
            Some(&identity.cli_id),
            Some(&identity.identity_hash),
            capabilities,
        )
    };
    if !matches!(
        request.current_action.as_str(),
        "allow" | "review" | "require-reapproval" | "warn"
    ) {
        return Ok(reply(GrantState::None, Vec::new()));
    }
    let Some(connection) = local_store_read::open_read_only(&store_path).map_err(store_error)?
    else {
        return Ok(reply(GrantState::None, Vec::new()));
    };
    let registry_package = matches!(
        request.source,
        LocalCliIdentitySourceV1::RegistryPackage { .. }
    );
    let accepted = crate::context_digest_local_cli::grant_identity_hashes(&request.source)
        .map_err(|_| "native_local_cli_grant_identity_invalid")?;
    let state = grant_decision(
        &connection,
        &identity.cli_id,
        &accepted,
        registry_package,
        request.command_id.as_deref().unwrap_or(OTHER_COMMAND_ID),
        &request.options,
    )?;
    let capabilities = if state == GrantState::Allowed {
        enabled_capabilities(&connection, &identity.cli_id)?
    } else {
        Vec::new()
    };
    Ok(reply(state, capabilities))
}

/// The grant answer the daemon reads for an allowed `PreToolUse` that
/// launches the CLI `source` names, as `decide_local_cli_grant` requests it.
pub(crate) fn decide_allowed_launch(
    guard_home: &str,
    source: &LocalCliIdentitySourceV1,
    command_id: Option<&str>,
    options: &[String],
) -> Result<Value, &'static str> {
    decide_launch(guard_home, "allow", source, command_id, options)
}

/// `decide_allowed_launch` for the action the daemon holds the request at:
/// the review lanes read the same grant, and every action outside
/// `GRANT_REFINABLE_ACTIONS` answers with no grant.
pub(crate) fn decide_launch(
    guard_home: &str,
    current_action: &str,
    source: &LocalCliIdentitySourceV1,
    command_id: Option<&str>,
    options: &[String],
) -> Result<Value, &'static str> {
    decide(&LocalCliGrantRequestV1 {
        schema: LOCAL_CLI_GRANT_REQUEST_SCHEMA.to_owned(),
        request_id: String::new(),
        store_path: store_text(guard_home),
        guard_home: guard_home.to_owned(),
        current_action: current_action.to_owned(),
        source: source.clone(),
        command_id: command_id.map(str::to_owned),
        options: options.to_vec(),
    })
}

/// Why this device has no allow or block decision for a CLI identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Undecided {
    /// No grant row, a row in neither state, or a block recorded for another
    /// identity.
    Never,
    /// The user allowed an earlier version of the file. The allow is bound to
    /// that content, so it does not cover this one.
    AllowedEarlierVersion,
}

/// `Some` when this device has no allow or block decision for the CLI: no
/// grant row, a row in neither state, or one recorded for another identity.
/// A missing store has none; an unreadable one is an error.
pub(crate) fn grant_unset(
    guard_home: &str,
    cli_id: &str,
    identity_hash: &str,
    source: &LocalCliIdentitySourceV1,
) -> Result<Option<Undecided>, &'static str> {
    let mut accepted =
        crate::context_digest_local_cli::grant_identity_hashes(source).unwrap_or_default();
    if !accepted.iter().any(|hash| hash == identity_hash) {
        accepted = vec![identity_hash.to_owned()];
    }
    let store_path = local_store_read::require_store_path(&store_text(guard_home), guard_home)
        .map_err(store_error)?;
    let Some(connection) = local_store_read::open_read_only(&store_path).map_err(store_error)?
    else {
        return Ok(Some(Undecided::Never));
    };
    require_supported_schema(&connection)?;
    if !table_exists(&connection, "local_cli_grant")? {
        return Ok(Some(Undecided::Never));
    }
    let row: Option<(String, String)> = connection
        .query_row(
            "select identity_hash, state from local_cli_grant where cli_id = ?1",
            params![cli_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| STORE_UNAVAILABLE)?;
    Ok(match row {
        Some((stored_hash, state))
            if accepted.contains(&stored_hash)
                && matches!(state.as_str(), "allowed" | "blocked") =>
        {
            None
        }
        Some((_, state)) if state == "allowed" => Some(Undecided::AllowedEarlierVersion),
        _ => Some(Undecided::Never),
    })
}

fn store_text(guard_home: &str) -> String {
    Path::new(guard_home)
        .join(local_store_read::STORE_FILE_NAME)
        .to_string_lossy()
        .into_owned()
}

/// The command catalog the daemon reads for `cli_id` (rows whose columns all
/// have their declared types), and whether any command of it is blocked.
pub(crate) fn command_catalog(
    guard_home: &str,
    cli_id: &str,
) -> Result<BTreeSet<String>, &'static str> {
    let store_path = local_store_read::require_store_path(&store_text(guard_home), guard_home)
        .map_err(store_error)?;
    let Some(connection) = local_store_read::open_read_only(&store_path).map_err(store_error)?
    else {
        return Ok(BTreeSet::new());
    };
    let mut catalog = BTreeSet::new();
    if table_exists(&connection, "local_cli_command")? {
        let mut statement = connection
            .prepare(
                "select command_id from local_cli_command where cli_id = ?1 \
                 and typeof(command_id) = 'text' and typeof(name) = 'text' \
                 and typeof(usage) = 'text' and typeof(description) = 'text' \
                 and (parent_id is null or typeof(parent_id) = 'text')",
            )
            .map_err(|_| STORE_UNAVAILABLE)?;
        let rows = statement
            .query_map(params![cli_id], |row| row.get::<_, String>(0))
            .map_err(|_| STORE_UNAVAILABLE)?;
        for row in rows {
            catalog.insert(row.map_err(|_| STORE_UNAVAILABLE)?);
        }
    }
    Ok(catalog)
}

fn outcome(
    state: GrantState,
    cli_id: Option<&str>,
    identity_hash: Option<&str>,
    capabilities: Vec<String>,
) -> Value {
    json!({
        "state": state.as_str(),
        "cli_id": cli_id,
        "identity_hash": identity_hash,
        "capabilities": capabilities,
    })
}

/// The sorted capabilities switched on for an allowed CLI connector. Other
/// surfaces, unknown names and non-text cells never count.
fn enabled_capabilities(
    connection: &Connection,
    cli_id: &str,
) -> Result<Vec<String>, &'static str> {
    if !table_exists(connection, "local_cli_grant_capability")?
        || !observed_as_cli(connection, cli_id)?
    {
        return Ok(Vec::new());
    }
    let mut statement = connection
        .prepare(
            "select capability from local_cli_grant_capability \
             where cli_id = ?1 and typeof(capability) = 'text' \
             and typeof(state) = 'text' and state = 'on'",
        )
        .map_err(|_| STORE_UNAVAILABLE)?;
    let rows = statement
        .query_map(params![cli_id], |row| row.get::<_, String>(0))
        .map_err(|_| STORE_UNAVAILABLE)?;
    let mut enabled = BTreeSet::new();
    for row in rows {
        let name = row.map_err(|_| STORE_UNAVAILABLE)?;
        if is_capability(&name) {
            enabled.insert(name);
        }
    }
    Ok(enabled.into_iter().collect())
}

fn store_error(error: StoreReadError) -> &'static str {
    match error {
        StoreReadError::PathInvalid => "native_local_cli_grant_path_invalid",
        StoreReadError::StoreUnavailable => STORE_UNAVAILABLE,
        StoreReadError::SchemaInvalid => "native_local_cli_grant_schema_invalid",
    }
}

fn grant_decision(
    connection: &Connection,
    cli_id: &str,
    accepted_hashes: &[String],
    registry_package: bool,
    command_id: &str,
    options: &[String],
) -> Result<GrantState, &'static str> {
    require_supported_schema(connection)?;
    if !table_exists(connection, "local_cli_grant")? {
        return Ok(GrantState::None);
    }
    let row: Option<(String, String)> = connection
        .query_row(
            "select identity_hash, state from local_cli_grant where cli_id = ?1",
            params![cli_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| STORE_UNAVAILABLE)?;
    let Some((stored_hash, raw_state)) = row else {
        return Ok(GrantState::None);
    };
    let allowed = match raw_state.as_str() {
        "allowed" => true,
        "blocked" => false,
        _ => return Ok(GrantState::None),
    };
    if !accepted_hashes.contains(&stored_hash) {
        return Ok(GrantState::None);
    }
    if !allowed {
        return Ok(GrantState::Blocked);
    }
    let command_state = if catalog_present(connection, cli_id)? {
        invocation_state(connection, cli_id, command_id, options)?
    } else {
        // Nothing to scope: the CLI-level allow covers every invocation.
        CommandState::Allow
    };
    if command_state == CommandState::Block {
        return Ok(GrantState::Blocked);
    }
    // A registry fetch runs whatever the registry serves, so only blocks bind.
    if registry_package {
        return Ok(GrantState::None);
    }
    if command_state == CommandState::Allow {
        return Ok(GrantState::Allowed);
    }
    if command_id != ROOT_COMMAND_ID
        && command_id != OTHER_COMMAND_ID
        && !options_decide(connection, cli_id, options)?
        && observation_surface(connection, cli_id)? == PACKAGE_SCRIPT_SURFACE
    {
        return Ok(GrantState::Allowed);
    }
    Ok(GrantState::None)
}

const STORE_UNAVAILABLE: &str = "native_local_cli_grant_store_unavailable";

/// A store written by a newer Guard stays unreadable rather than guessed at.
fn require_supported_schema(connection: &Connection) -> Result<(), &'static str> {
    match local_store_read::schema_version(connection).map_err(store_error)? {
        Some(version) if version > local_store_read::SUPPORTED_SCHEMA_VERSION => {
            Err("native_local_cli_grant_schema_unsupported")
        }
        _ => Ok(()),
    }
}

fn table_exists(connection: &Connection, table: &str) -> Result<bool, &'static str> {
    local_store_read::table_exists(connection, table).map_err(store_error)
}

/// A row counts as catalog only when every column has its declared type, so a
/// damaged row cannot pose as scoping.
fn catalog_present(connection: &Connection, cli_id: &str) -> Result<bool, &'static str> {
    if !table_exists(connection, "local_cli_command")? {
        return Ok(false);
    }
    connection
        .query_row(
            "select exists(select 1 from local_cli_command where cli_id = ?1 \
             and typeof(command_id) = 'text' and typeof(name) = 'text' \
             and typeof(usage) = 'text' and typeof(description) = 'text' \
             and (parent_id is null or typeof(parent_id) = 'text'))",
            params![cli_id],
            |row| row.get::<_, bool>(0),
        )
        .map_err(|_| STORE_UNAVAILABLE)
}

fn command_state(
    connection: &Connection,
    cli_id: &str,
    command_id: &str,
) -> Result<CommandState, &'static str> {
    if !table_exists(connection, "local_cli_command_grant")? {
        return Ok(CommandState::Inherit);
    }
    let raw: Option<String> = connection
        .query_row(
            "select state from local_cli_command_grant where cli_id = ?1 and command_id = ?2",
            params![cli_id, command_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| STORE_UNAVAILABLE)?;
    Ok(match raw.as_deref() {
        Some("allow") => CommandState::Allow,
        Some("block") => CommandState::Block,
        // `review` and anything unknown are not CLI command states.
        _ => CommandState::Inherit,
    })
}

/// Whether an observation row says `cli_id` is a CLI connector. Unlike
/// `observation_surface`, a missing row or table is not a CLI: a capability
/// was written for an observed `cli` surface, so one left without that
/// observation (a partial salvage) must not widen anything. A store from
/// before the surface column reads its rows as `cli`.
fn observed_as_cli(connection: &Connection, cli_id: &str) -> Result<bool, &'static str> {
    if !table_exists(connection, "local_cli_observation")? {
        return Ok(false);
    }
    let has_surface =
        local_store_read::column_exists(connection, "local_cli_observation", "surface")
            .map_err(store_error)?;
    let query = if has_surface {
        "select surface from local_cli_observation where cli_id = ?1"
    } else {
        "select 'cli' from local_cli_observation where cli_id = ?1"
    };
    let surface: Option<String> = connection
        .query_row(query, params![cli_id], |row| row.get(0))
        .optional()
        .map_err(|_| STORE_UNAVAILABLE)?;
    Ok(surface.as_deref() == Some(CLI_SURFACE))
}

fn observation_surface(connection: &Connection, cli_id: &str) -> Result<String, &'static str> {
    let has_surface =
        local_store_read::column_exists(connection, "local_cli_observation", "surface")
            .map_err(store_error)?;
    if !has_surface {
        return Ok("cli".to_owned());
    }
    let surface: Option<String> = connection
        .query_row(
            "select surface from local_cli_observation where cli_id = ?1",
            params![cli_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| STORE_UNAVAILABLE)?;
    Ok(surface.unwrap_or_else(|| "cli".to_owned()))
}

#[path = "local_cli_grant_options.rs"]
mod options;
pub(crate) use options::every_command_allowed;
pub(crate) use options::invocation_entries;
use options::{invocation_state, options_decide, MAX_OPTIONS};

#[cfg(test)]
#[path = "local_cli_grant_op_tests.rs"]
mod tests;
