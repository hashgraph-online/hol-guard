//! `LocalCliReallow` — native changed-identity local CLI re-allow effects.
//!
//! The resident reads the approval hint and the observed/granted connector
//! rows under one SQLite transaction. A changed identity can move an existing
//! allow only when the authority revision still matches the transaction's
//! snapshot. A second, read-only phase returns pending sibling approvals only
//! while that revision remains current. Python owns the approval gate and
//! continuation presentation for those returned rows.

use std::collections::HashMap;
use std::time::Duration;

use guard_contracts::{
    LocalCliReallowRequestV1, LocalCliReallowResultV1, LOCAL_CLI_REALLOW_MAX_BYTES,
    LOCAL_CLI_REALLOW_REQUEST_SCHEMA, LOCAL_CLI_REALLOW_RESULT_SCHEMA,
};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde_json::{json, Map, Value};

use crate::guard_store_args::Args;
use crate::guard_store_db::StoreError;
use crate::guard_store_local_cli_grants::command_states;
use crate::guard_store_observed_mcp::is_local_cli_id;
use crate::local_store_read::{self, StoreReadError};

const PHASE_REALLOW: &str = "reallow";
const PHASE_SIBLINGS: &str = "siblings";
const CLI_SURFACE: &str = "cli";
const HINT_SCHEMA: &str = "guard.connector-setup-hint.v1";
const MAX_REQUEST_ID_BYTES: usize = 256;
const MAX_TIMESTAMP_BYTES: usize = 128;
const MAX_SIBLINGS: usize = 2_000;
const CACHE_SIZE_KIB: i64 = 256 * 1024;
const MMAP_SIZE_BYTES: i64 = 1024 * 1024 * 1024;
const STORE_UNAVAILABLE: &str = "native_local_cli_reallow_store_unavailable";

pub(crate) fn evaluate_local_cli_reallow_request(
    request: &LocalCliReallowRequestV1,
) -> Result<Vec<u8>, String> {
    let request_sha256 = request_digest(request)?;
    if request.schema != LOCAL_CLI_REALLOW_REQUEST_SCHEMA {
        return Err("native_local_cli_reallow_schema_mismatch".to_owned());
    }
    validate_request(request)?;
    let outcome = match request.phase.as_str() {
        PHASE_REALLOW => reallow(request),
        PHASE_SIBLINGS => siblings(request),
        _ => Err("native_local_cli_reallow_phase_invalid"),
    };
    let (status, code, payload) = match outcome {
        Ok(payload) => ("ok".to_owned(), "ok".to_owned(), Some(payload)),
        Err(code) => ("error".to_owned(), code.to_owned(), None),
    };
    crate::resident_protocol::encode_response(&LocalCliReallowResultV1 {
        schema: LOCAL_CLI_REALLOW_RESULT_SCHEMA.to_owned(),
        request_id: request.request_id.clone(),
        request_sha256,
        status,
        code,
        payload,
    })
}

fn request_digest(request: &LocalCliReallowRequestV1) -> Result<String, String> {
    let material = serde_json::to_value(request)
        .map_err(|_| "native_local_cli_reallow_request_invalid".to_owned())?;
    let mut bytes = Vec::new();
    crate::context_digest_json::write_canonical_json_with_limit(
        &material,
        &mut bytes,
        LOCAL_CLI_REALLOW_MAX_BYTES,
    )
    .map_err(|_| "native_local_cli_reallow_request_too_large".to_owned())?;
    Ok(format!(
        "sha256:{}",
        guard_policy_snapshot::digest_bytes(&bytes)
    ))
}

fn validate_request(request: &LocalCliReallowRequestV1) -> Result<(), String> {
    if request.request_id.is_empty() || request.request_id.len() > MAX_REQUEST_ID_BYTES {
        return Err("native_local_cli_reallow_request_invalid".to_owned());
    }
    if request.now.is_empty() || request.now.len() > MAX_TIMESTAMP_BYTES {
        return Err("native_local_cli_reallow_request_invalid".to_owned());
    }
    if !(1..=crate::guard_store_op::MAX_BUSY_TIMEOUT_MS).contains(&request.busy_timeout_ms) {
        return Err("native_local_cli_reallow_request_invalid".to_owned());
    }
    match request.phase.as_str() {
        PHASE_REALLOW => {
            if request.expected_revision.is_some()
                || request.cli_id.is_some()
                || request.identity_hash.is_some()
            {
                return Err("native_local_cli_reallow_request_invalid".to_owned());
            }
        }
        PHASE_SIBLINGS => {
            let Some(revision) = request.expected_revision else {
                return Err("native_local_cli_reallow_request_invalid".to_owned());
            };
            if revision < 0 {
                return Err("native_local_cli_reallow_request_invalid".to_owned());
            }
            let (Some(cli_id), Some(identity_hash)) =
                (request.cli_id.as_deref(), request.identity_hash.as_deref())
            else {
                return Err("native_local_cli_reallow_request_invalid".to_owned());
            };
            if !is_local_cli_id(cli_id) || !valid_identity_hash(identity_hash) {
                return Err("native_local_cli_reallow_request_invalid".to_owned());
            }
        }
        _ => return Err("native_local_cli_reallow_phase_invalid".to_owned()),
    }
    Ok(())
}

fn valid_identity_hash(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn reallow(request: &LocalCliReallowRequestV1) -> Result<Value, &'static str> {
    let store_path = local_store_read::require_store_path(&request.store_path, &request.guard_home)
        .map_err(store_error)?;
    let connection = Connection::open_with_flags(
        &store_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| STORE_UNAVAILABLE)?;
    connection
        .busy_timeout(Duration::from_millis(request.busy_timeout_ms))
        .map_err(|_| STORE_UNAVAILABLE)?;
    apply_pragmas(&connection)?;
    require_supported_schema(&connection)?;
    connection
        .execute_batch("BEGIN IMMEDIATE")
        .map_err(|_| STORE_UNAVAILABLE)?;
    let outcome = reallow_transaction(&connection, request);
    match outcome {
        Ok(payload) => {
            connection
                .execute_batch("COMMIT")
                .map_err(|_| STORE_UNAVAILABLE)?;
            Ok(payload)
        }
        Err(code) => {
            let _ = connection.execute_batch("ROLLBACK");
            Err(code)
        }
    }
}

fn reallow_transaction(
    connection: &Connection,
    request: &LocalCliReallowRequestV1,
) -> Result<Value, &'static str> {
    let Some((status, queue_group_id, hint_json)) = connection
        .query_row(
            "select status, queue_group_id, extension_allow_hint_json \
             from approval_requests where request_id = ?1",
            params![request.request_id],
            |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|_| STORE_UNAVAILABLE)?
    else {
        return Ok(json!({"status": "unchanged"}));
    };
    if status.as_deref().is_some_and(|value| value != "pending") {
        return Ok(json!({"status": "unchanged"}));
    }
    let Some(hint) = parse_hint(hint_json.as_deref()) else {
        return Ok(json!({"status": "unchanged"}));
    };
    if !queue_group_id
        .as_deref()
        .is_some_and(|value| value.starts_with(&format!("connector:{}:", hint.identity_hash)))
    {
        return Ok(json!({"status": "unchanged"}));
    }
    let Some(observed_hash) = observed_cli_identity(connection, &hint.cli_id)? else {
        return Ok(json!({"status": "unchanged"}));
    };
    if observed_hash != hint.identity_hash {
        return Ok(json!({"status": "unchanged"}));
    }
    let Some(grant) = current_grant(connection, &hint.cli_id)? else {
        return Ok(json!({"status": "unchanged"}));
    };
    if grant.1 != "allowed" || grant.0 == hint.identity_hash {
        return Ok(json!({"status": "unchanged"}));
    }
    let states = if table_exists(connection, "local_cli_command_grant")? {
        command_states(connection, &hint.cli_id).map_err(|_| STORE_UNAVAILABLE)?
    } else {
        HashMap::new()
    };
    let command_states: Map<String, Value> = states
        .iter()
        .map(|(command_id, state)| (command_id.clone(), Value::from(state.clone())))
        .collect();
    let mut args = Map::new();
    args.insert("cli_id".to_owned(), Value::from(hint.cli_id.clone()));
    args.insert(
        "identity_hash".to_owned(),
        Value::from(hint.identity_hash.clone()),
    );
    args.insert("state".to_owned(), Value::from("allowed"));
    args.insert(
        "command_states".to_owned(),
        Value::Object(command_states.clone()),
    );
    args.insert(
        "expected_revision".to_owned(),
        Value::from(authority_revision(connection)?),
    );
    args.insert("updated_at".to_owned(), Value::from(request.now.clone()));
    let revision = crate::guard_store_continuity_write::upsert_grant(connection, &Args(&args))
        .map_err(|error| match error {
            StoreError::Value(message) if message == "local_cli_revision_conflict" => {
                "native_local_cli_reallow_revision_conflict"
            }
            StoreError::Invalid(code) => code,
            _ => STORE_UNAVAILABLE,
        })?
        .as_i64()
        .ok_or(STORE_UNAVAILABLE)?;
    Ok(json!({
        "status": "allowed",
        "cli_id": hint.cli_id,
        "identity_hash": hint.identity_hash,
        "revision": revision,
        "command_states": command_states,
    }))
}

fn siblings(request: &LocalCliReallowRequestV1) -> Result<Value, &'static str> {
    let store_path = local_store_read::require_store_path(&request.store_path, &request.guard_home)
        .map_err(store_error)?;
    let Some(connection) = local_store_read::open_read_only(&store_path).map_err(store_error)?
    else {
        return Ok(json!({"status": "ready", "request_ids": []}));
    };
    require_supported_schema(&connection)?;
    let expected_revision = request
        .expected_revision
        .ok_or("native_local_cli_reallow_request_invalid")?;
    let current_revision = authority_revision(&connection)?;
    if current_revision != expected_revision {
        return Ok(json!({
            "status": "skipped",
            "reason": "local_cli_revision_changed",
            "request_ids": [],
        }));
    }
    let cli_id = request
        .cli_id
        .as_deref()
        .ok_or("native_local_cli_reallow_request_invalid")?;
    let identity_hash = request
        .identity_hash
        .as_deref()
        .ok_or("native_local_cli_reallow_request_invalid")?;
    if !column_exists(
        &connection,
        "approval_requests",
        "extension_allow_hint_json",
    )? {
        return Ok(json!({"status": "ready", "request_ids": []}));
    }
    let prefix = format!("connector:{identity_hash}:%");
    let mut statement = connection
        .prepare(
            "select request_id, queue_group_id, extension_allow_hint_json \
             from approval_requests where (status is null or status = 'pending') \
             and queue_group_id like ?1 escape '\\' \
             order by last_seen_at desc, request_id asc limit ?2",
        )
        .map_err(|_| STORE_UNAVAILABLE)?;
    let rows = statement
        .query_map(params![prefix, (MAX_SIBLINGS + 1) as i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })
        .map_err(|_| STORE_UNAVAILABLE)?;
    let mut request_ids = Vec::new();
    for row in rows {
        let (request_id, queue_group_id, hint_json) = row.map_err(|_| STORE_UNAVAILABLE)?;
        if request_id == request.request_id
            || !queue_group_id
                .as_deref()
                .is_some_and(|group| group.starts_with(&format!("connector:{identity_hash}:")))
        {
            continue;
        }
        let Some(hint) = parse_hint(hint_json.as_deref()) else {
            continue;
        };
        if hint.cli_id == cli_id && hint.identity_hash == identity_hash {
            request_ids.push(request_id);
        }
    }
    if request_ids.len() > MAX_SIBLINGS {
        return Err("native_local_cli_reallow_siblings_too_many");
    }
    Ok(json!({"status": "ready", "request_ids": request_ids}))
}

#[derive(Debug)]
struct ConnectorHint {
    cli_id: String,
    identity_hash: String,
}

fn parse_hint(raw: Option<&str>) -> Option<ConnectorHint> {
    let value: Value = serde_json::from_str(raw?).ok()?;
    let object = value.as_object()?;
    if object.get("schema").and_then(Value::as_str) != Some(HINT_SCHEMA)
        || object.get("surface").and_then(Value::as_str) != Some(CLI_SURFACE)
    {
        return None;
    }
    let cli_id = object.get("cli_id").and_then(Value::as_str)?;
    let identity_hash = object.get("identity_hash").and_then(Value::as_str)?;
    (is_local_cli_id(cli_id) && valid_identity_hash(identity_hash)).then(|| ConnectorHint {
        cli_id: cli_id.to_owned(),
        identity_hash: identity_hash.to_owned(),
    })
}

fn current_grant(
    connection: &Connection,
    cli_id: &str,
) -> Result<Option<(String, String)>, &'static str> {
    if !table_exists(connection, "local_cli_grant")? {
        return Ok(None);
    }
    connection
        .query_row(
            "select identity_hash, state from local_cli_grant where cli_id = ?1",
            params![cli_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| STORE_UNAVAILABLE)
}

fn observed_cli_identity(
    connection: &Connection,
    cli_id: &str,
) -> Result<Option<String>, &'static str> {
    if !table_exists(connection, "local_cli_observation")? {
        return Ok(None);
    }
    let surface = if local_store_read::column_exists(connection, "local_cli_observation", "surface")
        .map_err(store_error)?
    {
        "surface"
    } else {
        "'cli'"
    };
    connection
        .query_row(
            &format!(
                "select identity_hash from local_cli_observation where cli_id = ?1 \
                 and {surface} = 'cli'"
            ),
            params![cli_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| STORE_UNAVAILABLE)
}

fn authority_revision(connection: &Connection) -> Result<i64, &'static str> {
    if !table_exists(connection, "local_cli_authority")? {
        return Ok(0);
    }
    connection
        .query_row(
            "select revision from local_cli_authority where singleton = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map(|value| value.unwrap_or(0))
        .map_err(|_| STORE_UNAVAILABLE)
}

fn table_exists(connection: &Connection, table: &str) -> Result<bool, &'static str> {
    local_store_read::table_exists(connection, table).map_err(store_error)
}

fn column_exists(connection: &Connection, table: &str, column: &str) -> Result<bool, &'static str> {
    local_store_read::column_exists(connection, table, column).map_err(store_error)
}

fn require_supported_schema(connection: &Connection) -> Result<(), &'static str> {
    match local_store_read::schema_version(connection).map_err(store_error)? {
        Some(version) if version > local_store_read::SUPPORTED_SCHEMA_VERSION => {
            Err("native_local_cli_reallow_schema_unsupported")
        }
        _ => Ok(()),
    }
}

fn apply_pragmas(connection: &Connection) -> Result<(), &'static str> {
    let journal: String = connection
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .map_err(|_| STORE_UNAVAILABLE)?;
    if journal.eq_ignore_ascii_case("wal") {
        connection
            .execute_batch("pragma synchronous=NORMAL")
            .map_err(|_| STORE_UNAVAILABLE)?;
    }
    connection
        .execute_batch(&format!(
            "pragma cache_size=-{CACHE_SIZE_KIB}; pragma mmap_size={MMAP_SIZE_BYTES};"
        ))
        .map_err(|_| STORE_UNAVAILABLE)
}

fn store_error(error: StoreReadError) -> &'static str {
    match error {
        StoreReadError::PathInvalid => "native_local_cli_reallow_path_invalid",
        StoreReadError::StoreUnavailable => STORE_UNAVAILABLE,
        StoreReadError::SchemaInvalid => "native_local_cli_reallow_schema_invalid",
    }
}

#[cfg(test)]
#[path = "local_cli_reallow_op_tests.rs"]
mod tests;
