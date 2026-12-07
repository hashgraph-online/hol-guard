//! `LocalCliReallow` — native changed-identity local CLI re-allow effects.
//!
//! The resident reads the approval hint and the observed/granted connector
//! rows under one SQLite transaction. A changed identity can move an existing
//! allow only when the authority revision still matches the transaction's
//! snapshot. The mutation also commits the continuity removal tombstone,
//! active-item override and guard event with the grant. A second, read-only
//! phase returns pending sibling approvals only while that revision remains
//! current. Python owns the approval gate and continuation presentation for
//! those returned rows.

use std::{collections::BTreeSet, time::Duration};

use guard_contracts::{
    LocalCliReallowRequestV1, LocalCliReallowResultV1, LOCAL_CLI_REALLOW_MAX_BYTES,
    LOCAL_CLI_REALLOW_REQUEST_SCHEMA, LOCAL_CLI_REALLOW_RESULT_SCHEMA,
};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, Visitor};
use serde::Deserializer;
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
    let states = command_states(connection, &hint.cli_id).map_err(|_| STORE_UNAVAILABLE)?;
    let command_states: Map<String, Value> = states
        .iter()
        .map(|(command_id, state)| (command_id.clone(), Value::from(state.clone())))
        .collect();
    let revision = apply_reallow_continuity(connection, &hint, command_states.clone(), request)
        .map_err(|error| match error {
            StoreError::Value(message) if message == "local_cli_revision_conflict" => {
                "native_local_cli_reallow_revision_conflict"
            }
            StoreError::Invalid(code) => code,
            _ => STORE_UNAVAILABLE,
        })?;
    Ok(json!({
        "status": "allowed",
        "cli_id": hint.cli_id,
        "identity_hash": hint.identity_hash,
        "revision": revision,
        "command_states": command_states,
    }))
}

fn apply_reallow_continuity(
    connection: &Connection,
    hint: &ConnectorHint,
    command_states: Map<String, Value>,
    request: &LocalCliReallowRequestV1,
) -> Result<i64, StoreError> {
    let (active, stored_item_order) = sync_payload(connection, "custom_extension_continuity")
        .map_err(|_| StoreError::Runtime(STORE_UNAVAILABLE.to_owned()))?;
    let (removals, _) = sync_payload(connection, "custom_extension_continuity_local_removals")
        .map_err(|_| StoreError::Runtime(STORE_UNAVAILABLE.to_owned()))?;
    let local = local_continuity_item(connection, &hint.cli_id)
        .map_err(|_| StoreError::Runtime(STORE_UNAVAILABLE.to_owned()))?;
    if local.is_none() {
        return Err(StoreError::Runtime(STORE_UNAVAILABLE.to_owned()));
    }
    let mut plan_request = Map::new();
    plan_request.insert("operation".to_owned(), Value::from("local_mutation"));
    plan_request.insert("cli_id".to_owned(), Value::from(hint.cli_id.clone()));
    plan_request.insert(
        "identity_hash".to_owned(),
        Value::from(hint.identity_hash.clone()),
    );
    plan_request.insert("state".to_owned(), Value::from("allowed"));
    plan_request.insert("now".to_owned(), Value::from(request.now.clone()));
    plan_request.insert("active".to_owned(), active.clone());
    plan_request.insert(
        "active_item_order".to_owned(),
        active_item_order(&active, stored_item_order.as_deref()),
    );
    plan_request.insert("removals".to_owned(), removals.clone());
    plan_request.insert(
        "local".to_owned(),
        local.clone().map_or(Value::Null, Value::Object),
    );
    let planned = crate::custom_extension_continuity::evaluate(&Value::Object(plan_request))
        .map_err(|_| StoreError::Runtime(STORE_UNAVAILABLE.to_owned()))?;
    let planned = planned
        .as_object()
        .ok_or_else(|| StoreError::Runtime(STORE_UNAVAILABLE.to_owned()))?;
    if planned.get("error").is_some_and(|error| !error.is_null()) {
        return Err(StoreError::Runtime(STORE_UNAVAILABLE.to_owned()));
    }
    let sync_payloads = planned_sync_payloads(planned.get("writes"))?;
    let events = planned_events(planned.get("event"))?;
    let observation_precondition = planned
        .get("observation_precondition")
        .cloned()
        .ok_or_else(|| StoreError::Runtime(STORE_UNAVAILABLE.to_owned()))?;
    let expected_revision = authority_revision(connection).map_err(|code| match code {
        "native_local_cli_reallow_store_unavailable" => {
            StoreError::Runtime(STORE_UNAVAILABLE.to_owned())
        }
        _ => StoreError::Invalid(code),
    })?;
    let mut args = Map::new();
    args.insert(
        "expected_revision".to_owned(),
        Value::from(expected_revision),
    );
    args.insert("updated_at".to_owned(), Value::from(request.now.clone()));
    args.insert(
        "updates".to_owned(),
        Value::Array(vec![Value::Object({
            let mut value = Map::new();
            value.insert("cli_id".to_owned(), Value::from(hint.cli_id.clone()));
            value.insert(
                "identity_hash".to_owned(),
                Value::from(hint.identity_hash.clone()),
            );
            value.insert("state".to_owned(), Value::from("allowed"));
            value.insert("command_states".to_owned(), Value::Object(command_states));
            value
        })]),
    );
    args.insert("sync_payloads".to_owned(), Value::Object(sync_payloads));
    args.insert("events".to_owned(), Value::Array(events));
    args.insert(
        "sync_preconditions".to_owned(),
        json!({
            "custom_extension_continuity": active,
            "custom_extension_continuity_local_removals": removals,
        }),
    );
    args.insert(
        "observation_preconditions".to_owned(),
        json!({hint.cli_id.clone(): observation_precondition}),
    );
    crate::guard_store_continuity_write::apply_continuity(connection, &Args(&args))?
        .as_i64()
        .ok_or_else(|| StoreError::Runtime(STORE_UNAVAILABLE.to_owned()))
}

fn planned_sync_payloads(value: Option<&Value>) -> Result<Map<String, Value>, StoreError> {
    let writes = value
        .and_then(Value::as_array)
        .ok_or_else(|| StoreError::Runtime(STORE_UNAVAILABLE.to_owned()))?;
    let mut payloads = Map::new();
    for write in writes {
        let object = write
            .as_object()
            .ok_or_else(|| StoreError::Runtime(STORE_UNAVAILABLE.to_owned()))?;
        let stores = object
            .get("stores")
            .and_then(Value::as_array)
            .ok_or_else(|| StoreError::Runtime(STORE_UNAVAILABLE.to_owned()))?;
        let payload = object
            .get("payload")
            .ok_or_else(|| StoreError::Runtime(STORE_UNAVAILABLE.to_owned()))?;
        let stores = stores
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| StoreError::Runtime(STORE_UNAVAILABLE.to_owned()))?;
        if stores.is_empty() || !payload.is_object() {
            return Err(StoreError::Runtime(STORE_UNAVAILABLE.to_owned()));
        }
        let removals_only = stores.len() == 1 && stores[0] == "removals";
        let order = object
            .get("item_order")
            .ok_or_else(|| StoreError::Runtime(STORE_UNAVAILABLE.to_owned()))?;
        let has_order = !order.is_null();
        if (stores.contains(&"removals") && !removals_only) || removals_only == has_order {
            return Err(StoreError::Runtime(STORE_UNAVAILABLE.to_owned()));
        }
        let encoded = ordered_sync_payload(payload, has_order.then_some(order))?;
        for role in stores {
            let key = match role {
                "state" => "custom_extension_continuity",
                "removals" => "custom_extension_continuity_local_removals",
                _ => return Err(StoreError::Runtime(STORE_UNAVAILABLE.to_owned())),
            };
            if payloads
                .insert(key.to_owned(), Value::from(encoded.clone()))
                .is_some()
            {
                return Err(StoreError::Runtime(STORE_UNAVAILABLE.to_owned()));
            }
        }
    }
    if !payloads.contains_key("custom_extension_continuity_local_removals") {
        return Err(StoreError::Runtime(STORE_UNAVAILABLE.to_owned()));
    }
    Ok(payloads)
}

fn ordered_sync_payload(payload: &Value, item_order: Option<&Value>) -> Result<String, StoreError> {
    let Some(item_order) = item_order else {
        let mut encoded = String::new();
        append_python_default_json(&mut encoded, payload)?;
        return Ok(encoded);
    };
    let Some(order) = item_order.as_array() else {
        return Err(StoreError::Runtime(STORE_UNAVAILABLE.to_owned()));
    };
    let Some(items) = payload.get("items").and_then(Value::as_object) else {
        return Err(StoreError::Runtime(STORE_UNAVAILABLE.to_owned()));
    };
    let order = order
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| StoreError::Runtime(STORE_UNAVAILABLE.to_owned()))?;
    let unique = order.iter().copied().collect::<BTreeSet<_>>();
    if order.len() != items.len()
        || unique.len() != order.len()
        || order.iter().any(|key| !items.contains_key(*key))
    {
        return Err(StoreError::Runtime(STORE_UNAVAILABLE.to_owned()));
    }
    let Some(payload) = payload.as_object() else {
        return Err(StoreError::Runtime(STORE_UNAVAILABLE.to_owned()));
    };
    let mut encoded = String::from("{");
    for (index, (key, value)) in payload.iter().enumerate() {
        if index > 0 {
            encoded.push_str(", ");
        }
        append_json_key(&mut encoded, key)?;
        encoded.push_str(": ");
        if key == "items" {
            encoded.push('{');
            for (item_index, item_key) in order.iter().enumerate() {
                if item_index > 0 {
                    encoded.push_str(", ");
                }
                append_json_key(&mut encoded, item_key)?;
                encoded.push_str(": ");
                let item = items
                    .get(*item_key)
                    .ok_or_else(|| StoreError::Runtime(STORE_UNAVAILABLE.to_owned()))?;
                append_python_default_json(&mut encoded, item)?;
            }
            encoded.push('}');
        } else {
            append_python_default_json(&mut encoded, value)?;
        }
    }
    encoded.push('}');
    Ok(encoded)
}

fn append_json_key(encoded: &mut String, key: &str) -> Result<(), StoreError> {
    encoded.push_str(
        &crate::guard_store_json::dumps_default(&Value::String(key.to_owned()))
            .ok_or_else(|| StoreError::Runtime(STORE_UNAVAILABLE.to_owned()))?,
    );
    Ok(())
}

fn append_python_default_json(encoded: &mut String, value: &Value) -> Result<(), StoreError> {
    match value {
        Value::Object(entries) => {
            encoded.push('{');
            for (index, (key, value)) in entries.iter().enumerate() {
                if index > 0 {
                    encoded.push_str(", ");
                }
                append_json_key(encoded, key)?;
                encoded.push_str(": ");
                append_python_default_json(encoded, value)?;
            }
            encoded.push('}');
        }
        Value::Array(items) => {
            encoded.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    encoded.push_str(", ");
                }
                append_python_default_json(encoded, item)?;
            }
            encoded.push(']');
        }
        _ => encoded.push_str(
            &crate::guard_store_json::dumps_default(value)
                .ok_or_else(|| StoreError::Runtime(STORE_UNAVAILABLE.to_owned()))?,
        ),
    }
    Ok(())
}

fn planned_events(value: Option<&Value>) -> Result<Vec<Value>, StoreError> {
    let event = value
        .and_then(Value::as_array)
        .ok_or_else(|| StoreError::Runtime(STORE_UNAVAILABLE.to_owned()))?;
    if event.len() != 2 {
        return Err(StoreError::Runtime(STORE_UNAVAILABLE.to_owned()));
    }
    let name = event[0]
        .as_str()
        .ok_or_else(|| StoreError::Runtime(STORE_UNAVAILABLE.to_owned()))?;
    let mut payload = String::new();
    append_python_default_json(&mut payload, &event[1])?;
    Ok(vec![json!([name, payload])])
}

fn sync_payload(
    connection: &Connection,
    key: &str,
) -> Result<(Value, Option<Vec<String>>), rusqlite::Error> {
    let raw: Option<Option<Vec<u8>>> = connection
        .query_row(
            "select cast(payload_json as blob) from sync_state where state_key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()?;
    let Some(bytes) = raw.flatten() else {
        return Ok((Value::Null, None));
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return Err(rusqlite::Error::InvalidQuery);
    };
    let value: Value = serde_json::from_str(&text).map_err(|_| rusqlite::Error::InvalidQuery)?;
    if value.is_object() || value.is_array() {
        let order = value
            .is_object()
            .then(|| stored_item_order(&text))
            .transpose()?;
        Ok((value, order))
    } else {
        Ok((Value::Null, None))
    }
}

fn stored_item_order(text: &str) -> Result<Vec<String>, rusqlite::Error> {
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let order = deserializer
        .deserialize_map(StoredItemOrderVisitor)
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    deserializer
        .end()
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    Ok(order.unwrap_or_default())
}

struct StoredItemOrderVisitor;

impl<'de> Visitor<'de> for StoredItemOrderVisitor {
    type Value = Option<Vec<String>>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a continuity object")
    }

    fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut order = None;
        while let Some(key) = map.next_key::<String>()? {
            if key == "items" {
                order = Some(map.next_value_seed(ItemOrderSeed)?);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(order)
    }
}

struct ItemOrderSeed;

impl<'de> DeserializeSeed<'de> for ItemOrderSeed {
    type Value = Vec<String>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_map(ItemOrderVisitor)
    }
}

struct ItemOrderVisitor;

impl<'de> Visitor<'de> for ItemOrderVisitor {
    type Value = Vec<String>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an items object")
    }

    fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut order = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            order.push(key);
            map.next_value::<IgnoredAny>()?;
        }
        Ok(order)
    }
}

fn active_item_order(active: &Value, stored_order: Option<&[String]>) -> Value {
    let Some(items) = active.get("items").and_then(Value::as_object) else {
        return Value::Array(Vec::new());
    };
    let mut seen = BTreeSet::new();
    let mut order = Vec::with_capacity(items.len());
    for key in stored_order.into_iter().flatten() {
        if items.contains_key(key) && seen.insert(key.as_str()) {
            order.push(Value::String(key.clone()));
        }
    }
    for key in items.keys() {
        if seen.insert(key.as_str()) {
            order.push(Value::String(key.clone()));
        }
    }
    Value::Array(order)
}

fn local_continuity_item(
    connection: &Connection,
    cli_id: &str,
) -> Result<Option<Map<String, Value>>, rusqlite::Error> {
    let Some((identity_hash, kind, name, interpreter_name, example_label, observed_count, surface)) =
        connection
            .query_row(
                "select identity_hash, kind, name, interpreter_name, example_label, observed_count, surface \
                 from local_cli_observation where cli_id = ?1",
                params![cli_id],
                |row| {
                    Ok((
                        row.get::<_, Option<String>>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                        row.get::<_, Option<String>>(6)?,
                    ))
                },
            )
            .optional()?
    else {
        return Ok(None);
    };
    let Some(identity_hash) = identity_hash else {
        return Ok(None);
    };
    let command_ids = connection
        .prepare(
            "select command_id from local_cli_command \
             where cli_id = ?1 order by sort_index asc, command_id asc",
        )?
        .query_map(params![cli_id], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(Map::from_iter([
        ("cli_id".to_owned(), Value::from(cli_id)),
        ("identity_hash".to_owned(), Value::from(identity_hash)),
        ("kind".to_owned(), kind.map_or(Value::Null, Value::from)),
        ("name".to_owned(), name.map_or(Value::Null, Value::from)),
        (
            "interpreter_name".to_owned(),
            interpreter_name.map_or(Value::Null, Value::from),
        ),
        (
            "example_label".to_owned(),
            example_label.map_or(Value::Null, Value::from),
        ),
        (
            "observed_count".to_owned(),
            observed_count.map_or(Value::Null, Value::from),
        ),
        (
            "surface".to_owned(),
            surface.map_or(Value::Null, Value::from),
        ),
        ("command_ids".to_owned(), json!(command_ids)),
    ])))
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
    let prefix = format!("connector:{identity_hash}:%");
    let mut statement = connection
        .prepare(
            "select request_id, queue_group_id, extension_allow_hint_json \
             from approval_requests where (status is null or status = 'pending') \
             and queue_group_id like ?1 escape '\\' \
             order by last_seen_at desc, request_id asc",
        )
        .map_err(|_| STORE_UNAVAILABLE)?;
    let rows = statement
        .query_map(params![prefix], |row| {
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
            if request_ids.len() > MAX_SIBLINGS {
                return Err("native_local_cli_reallow_siblings_too_many");
            }
        }
    }
    drop(statement);
    if authority_revision(&connection)? != expected_revision {
        return Ok(json!({
            "status": "skipped",
            "reason": "local_cli_revision_changed",
            "request_ids": [],
        }));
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
    let value =
        crate::hook_direct::saved_decision::review_queue::connector::validated_setup_hint(&value)?;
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
    if !local_store_read::column_exists(connection, "local_cli_observation", "surface")
        .map_err(store_error)?
    {
        return Err("native_local_cli_reallow_schema_outdated");
    }
    connection
        .query_row(
            "select identity_hash from local_cli_observation where cli_id = ?1 \
             and surface = 'cli'",
            params![cli_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| STORE_UNAVAILABLE)
}

fn authority_revision(connection: &Connection) -> Result<i64, &'static str> {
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
        Some(version) if version == local_store_read::SUPPORTED_SCHEMA_VERSION => {
            for table in [
                "local_cli_authority",
                "local_cli_observation",
                "local_cli_grant",
                "local_cli_command",
                "local_cli_command_grant",
                "approval_requests",
                "sync_state",
                "guard_events",
            ] {
                if !table_exists(connection, table)? {
                    return Err("native_local_cli_reallow_schema_outdated");
                }
            }
            for (table, column) in [
                ("local_cli_observation", "surface"),
                ("local_cli_observation", "observed_count"),
                ("local_cli_observation", "interpreter_name"),
                ("approval_requests", "extension_allow_hint_json"),
                ("approval_requests", "last_seen_at"),
            ] {
                if !column_exists(connection, table, column)? {
                    return Err("native_local_cli_reallow_schema_outdated");
                }
            }
            Ok(())
        }
        _ => Err("native_local_cli_reallow_schema_outdated"),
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
