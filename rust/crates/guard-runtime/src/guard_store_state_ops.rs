//! Small `guard.db` state methods: the latest artifact diff, the configured
//! OAuth source profiles and the managed policy-bundle keyring mirror. Each
//! runs as one store transaction; Python supplies instants and encoded
//! payload text and decides nothing here.

use rusqlite::Connection;
use serde_json::{json, Value};

use crate::guard_store_args::Args;
use crate::guard_store_db::{
    exec, query_all, query_one, text, value_error, StoreError, StoreResult,
};

#[path = "guard_store_workspace_assessment_admissions.rs"]
mod assessment_admissions;
#[path = "guard_store_workspace_assessment_queue.rs"]
mod assessment_queue;
#[path = "guard_store_policy_presence.rs"]
mod policy_presence;
#[path = "guard_store_workspace_fix_proposals.rs"]
mod workspace_fix_proposals;

#[path = "guard_store_workspace_assessment_reads.rs"]
mod workspace_assessment;
pub(crate) use workspace_assessment::summary as assessment_summary;
pub(crate) use workspace_assessment::CODEBASE_REPORT_FEATURE;
pub(crate) use workspace_fix_proposals::VERIFY_FEATURE as WORKSPACE_FIX_VERIFY_FEATURE;

#[path = "guard_store_catalog_writer_version.rs"]
mod catalog_writer_version;

#[path = "guard_store_cloud_workspace_id.rs"]
mod cloud_workspace_id;

use crate::guard_store_native_schema as native_schema;

const OAUTH_STATE_KEY: &str = "oauth_local_credentials";
const MIRROR_STATE_KEYS: [&str; 3] = [
    "managed_policy_bundle_keyring_provenance",
    "managed_policy_bundle_keyring_mirror",
    "policy_bundle_keyring",
];

pub(crate) fn handles(method: &str) -> bool {
    policy_presence::handles(method)
        || matches!(
            method,
            "artifact_latest_diff"
                | "oauth_sources_list"
                | "managed_keyring_reconcile"
                | "upsert_runtime_state"
                | "repair_daemon_registration"
                | "get_runtime_state"
                | "clear_runtime_state"
                | "hook_approval_center_origin"
        )
        || assessment_queue::handles(method)
        || assessment_admissions::handles(method)
        || workspace_fix_proposals::handles(method)
        || workspace_assessment::handles(method)
        || catalog_writer_version::handles(method)
        || cloud_workspace_id::handles(method)
        || native_schema::handles(method)
}

// The summary also needs the actual authenticated request home for its
// compatibility proof of the old runner frame, not a caller-supplied alias.
pub(crate) fn scopes(method: &str) -> bool {
    method == assessment_summary::METHOD || handles(method)
}

pub(crate) fn scoped(
    connection: &Connection,
    method: &str,
    args: &Args,
    request: &guard_contracts::GuardStoreRequestV1,
) -> StoreResult<Value> {
    if method == assessment_summary::METHOD {
        return assessment_summary::summarize(connection, args, &request.guard_home);
    }
    dispatch(connection, method, args)
}

pub(crate) fn dispatch(connection: &Connection, method: &str, args: &Args) -> StoreResult<Value> {
    match method {
        _ if policy_presence::handles(method) => policy_presence::dispatch(connection, method),
        "artifact_latest_diff" => latest_diff(connection, args),
        "oauth_sources_list" => oauth_sources(connection),
        "managed_keyring_reconcile" => reconcile_keyring(connection, args),
        "upsert_runtime_state" => upsert_runtime_state(connection, args),
        "repair_daemon_registration" => repair_daemon_registration(connection, args),
        "get_runtime_state" => runtime_state(connection),
        "clear_runtime_state" => clear_runtime_state(connection, args),
        "hook_approval_center_origin" => hook_approval_center_origin(connection),
        _ if assessment_queue::handles(method) => {
            assessment_queue::dispatch(connection, method, args)
        }
        _ if assessment_admissions::handles(method) => {
            assessment_admissions::dispatch(connection, method, args)
        }
        _ if workspace_fix_proposals::handles(method) => {
            workspace_fix_proposals::dispatch(connection, method, args)
        }
        _ if workspace_assessment::handles(method) => {
            workspace_assessment::dispatch(connection, method, args)
        }
        _ if catalog_writer_version::handles(method) => {
            catalog_writer_version::dispatch(connection, args)
        }
        _ if cloud_workspace_id::handles(method) => cloud_workspace_id::dispatch(connection),
        _ if native_schema::handles(method) => native_schema::dispatch(connection),
        _ => Err(StoreError::Invalid("native_guard_store_method_unknown")),
    }
}

fn parse_json(raw: &str) -> StoreResult<Value> {
    serde_json::from_str(raw).or_else(|_| value_error("invalid stored JSON"))
}

fn latest_diff(connection: &Connection, args: &Args) -> StoreResult<Value> {
    let row = query_one(
        connection,
        "select artifact_id, harness, changed_fields_json, previous_hash, current_hash, recorded_at \
         from artifact_diffs where harness = ? and artifact_id = ? order by diff_id desc limit 1",
        &[
            Value::from(args.str("harness")?),
            Value::from(args.str("artifact_id")?),
        ],
    )?;
    let Some(row) = row else {
        return Ok(Value::Null);
    };
    Ok(json!({
        "artifact_id": text(&row, "artifact_id"),
        "harness": text(&row, "harness"),
        "changed_fields": parse_json(text(&row, "changed_fields_json"))?,
        "previous_hash": row.get("previous_hash").cloned().unwrap_or(Value::Null),
        "current_hash": text(&row, "current_hash"),
        "recorded_at": text(&row, "recorded_at"),
    }))
}

fn oauth_sources(connection: &Connection) -> StoreResult<Value> {
    let prefix = format!("{OAUTH_STATE_KEY}:");
    let rows = query_all(
        connection,
        "select state_key, payload_json from sync_state where state_key = ? or state_key like ?",
        &[
            Value::from(OAUTH_STATE_KEY),
            Value::from(format!("{prefix}%")),
        ],
    )?;
    let mut sources = Vec::new();
    for row in &rows {
        let key = text(row, "state_key");
        let source = if key == OAUTH_STATE_KEY {
            "default"
        } else if let Some(name) = key.strip_prefix(&prefix) {
            name
        } else {
            continue;
        };
        let Value::Object(payload) = parse_json(text(row, "payload_json"))? else {
            continue;
        };
        let string_or_null = |name: &str| match payload.get(name) {
            Some(value @ Value::String(_)) => value.clone(),
            _ => Value::Null,
        };
        sources.push(json!({
            "source": source,
            "issuer": string_or_null("issuer"),
            "workspace_id": string_or_null("workspace_id"),
        }));
    }
    Ok(Value::Array(sources))
}

/// Records the serving daemon's identity and its latest heartbeat in the one
/// `guard_runtime_state` row.
fn upsert_runtime_state(connection: &Connection, args: &Args) -> StoreResult<Value> {
    exec(
        connection,
        "insert into guard_runtime_state ( \
           state_key, session_id, daemon_host, daemon_port, started_at, last_heartbeat_at) \
         values ('runtime', ?, ?, ?, ?, ?) \
         on conflict(state_key) do update set \
           session_id = excluded.session_id, daemon_host = excluded.daemon_host, \
           daemon_port = excluded.daemon_port, started_at = excluded.started_at, \
           last_heartbeat_at = excluded.last_heartbeat_at",
        &[
            Value::from(args.str("session_id")?),
            Value::from(args.str("daemon_host")?),
            Value::from(args.int("daemon_port")?),
            Value::from(args.str("started_at")?),
            Value::from(args.str("last_heartbeat_at")?),
        ],
    )?;
    Ok(Value::Null)
}

/// Refresh the serving session, or replace a predecessor that can no longer
/// own the row. The store dispatcher takes the write transaction before this
/// reads the row, so a foreign heartbeat cannot change between check and write.
fn repair_daemon_registration(connection: &Connection, args: &Args) -> StoreResult<Value> {
    use crate::guard_store_json::epoch_micros;

    const STALE_HEARTBEAT_MICROS: i128 = 60_000_000;
    let session = args.str("session_id")?;
    let port = args.int("daemon_port")?;
    let heartbeat = args.str("last_heartbeat_at")?;
    let Some(now) = epoch_micros(heartbeat) else {
        return value_error("invalid runtime heartbeat");
    };
    let state = runtime_state(connection)?;
    let current = state["session_id"].as_str();
    if session.is_empty() {
        return Ok(json!(current));
    }
    if current == Some(session) {
        exec(
            connection,
            "update guard_runtime_state set last_heartbeat_at = ? where state_key = 'runtime'",
            &[Value::from(heartbeat)],
        )?;
    } else if current.is_none()
        || state["daemon_port"].as_i64() == Some(port)
        || state["last_heartbeat_at"]
            .as_str()
            .and_then(epoch_micros)
            .is_none_or(|last| now - last > STALE_HEARTBEAT_MICROS)
    {
        upsert_runtime_state(connection, args)?;
    } else {
        return Ok(json!(current));
    }
    Ok(json!(session))
}

/// The serving daemon's recorded identity, or null before one is recorded.
/// A row whose text fields are not text, or whose port is not a whole
/// number, is refused rather than coerced.
fn runtime_state(connection: &Connection) -> StoreResult<Value> {
    let row = query_one(
        connection,
        "select session_id, daemon_host, daemon_port, started_at, last_heartbeat_at \
         from guard_runtime_state where state_key = 'runtime'",
        &[],
    )?;
    let Some(row) = row else {
        return Ok(Value::Null);
    };
    let mut state = serde_json::Map::new();
    for name in [
        "session_id",
        "daemon_host",
        "started_at",
        "last_heartbeat_at",
    ] {
        let Some(value) = row.get(name).and_then(Value::as_str) else {
            return value_error("invalid runtime state row");
        };
        state.insert(name.to_owned(), Value::from(value));
    }
    let Some(port) = row.get("daemon_port").and_then(Value::as_i64) else {
        return value_error("invalid runtime state row");
    };
    state.insert("daemon_port".to_owned(), Value::from(port));
    Ok(Value::Object(state))
}

/// Removes the runtime row only while the named session still owns it, so a
/// stopping daemon never clears the row a newer daemon has written.
fn clear_runtime_state(connection: &Connection, args: &Args) -> StoreResult<Value> {
    exec(
        connection,
        "delete from guard_runtime_state where state_key = 'runtime' and session_id = ?",
        &[Value::from(args.str("session_id")?)],
    )?;
    Ok(Value::Null)
}

/// The daemon's recorded listening origin. Before it publishes a binding,
/// the hook can show a default inbox address but the direct lane stays unbound.
fn hook_approval_center_origin(connection: &Connection) -> StoreResult<Value> {
    let row = query_one(
        connection,
        "select daemon_host, daemon_port from guard_runtime_state where state_key = 'runtime'",
        &[],
    )?;
    let Some(row) = row else {
        return Ok(Value::Null);
    };
    let Some(host) = row["daemon_host"].as_str() else {
        return Ok(Value::Null);
    };
    let Some(port) = row["daemon_port"].as_u64().filter(|port| *port > 0) else {
        return Ok(Value::Null);
    };
    let origin = if host.contains(':') && !host.starts_with('[') {
        format!("http://[{host}]:{port}")
    } else {
        format!("http://{host}:{port}")
    };
    Ok(Value::String(origin))
}

/// Writes the diagnostic mirror, the emptied local anchor slot and the
/// provenance marker together, or clears all three. A clear without the
/// provenance marker is a no-op unless forced, so deleting the user-writable
/// marker cannot preserve a replacement local anchor.
fn reconcile_keyring(connection: &Connection, args: &Args) -> StoreResult<Value> {
    let now = args.str("now")?;
    if !args.flag("configured")? {
        let marker = query_one(
            connection,
            "select 1 as present from sync_state where state_key = ?",
            &[Value::from(MIRROR_STATE_KEYS[0])],
        )?;
        if marker.is_none() && !args.flag("force_clear")? {
            return Ok(Value::Bool(false));
        }
        exec(
            connection,
            "delete from sync_state where state_key in (?,?,?)",
            &MIRROR_STATE_KEYS.map(Value::from),
        )?;
        return Ok(Value::Bool(true));
    }
    let payloads = [
        args.str("provenance_json")?,
        args.str("managed_keyring_json")?,
        args.str("local_keyring_json")?,
    ];
    for (state_key, payload_json) in MIRROR_STATE_KEYS.iter().zip(payloads) {
        exec(
            connection,
            "insert into sync_state (state_key, payload_json, updated_at) values (?, ?, ?) \
             on conflict(state_key) do update set \
             payload_json = excluded.payload_json, updated_at = excluded.updated_at",
            &[
                Value::from(*state_key),
                Value::from(payload_json),
                Value::from(now),
            ],
        )?;
    }
    Ok(Value::Bool(true))
}

#[cfg(test)]
#[path = "guard_store_runtime_state_tests.rs"]
mod runtime_state_tests;
