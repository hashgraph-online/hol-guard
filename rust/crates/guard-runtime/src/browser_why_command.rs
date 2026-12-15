//! The `browser-why` command behind `hol-guard browser why <request-id|last>` (BPN-T030).
//!
//! It reads one stored browser approval and says why Guard asked: the rule's action, the facts
//! the decision used and the stored field each came from, and for every reason code the plain
//! reason and the smallest grant or setup change that would have kept it quiet. `last` picks the
//! newest stored browser approval. The store is opened read-only; nothing is written or sent,
//! and no saved grant or setting is read as a decision.

use std::path::Path;

use rusqlite::{params, OptionalExtension, Row};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::browser_why_text::why_text;
use crate::local_store_read::{open_read_only, table_exists, STORE_FILE_NAME};

pub(crate) const COMMAND: &str = "browser-why";

/// The word that asks for the newest stored browser approval.
pub(crate) const LAST: &str = "last";

const REQUEST_ID_MAX_BYTES: usize = 128;
const FACT_MAX_CHARS: usize = 256;
const MAX_LIST_ITEMS: usize = 16;
const INTENT_SOURCE: &str = "approval_requests.browser_intent_json";

/// The stored intent fields shown as facts, with the name each is shown under.
const FACT_FIELDS: [(&str, &str); 7] = [
    ("driver", "mcp_server_name"),
    ("tool", "mcp_tool_name"),
    ("intent", "intent"),
    ("operation", "operation"),
    ("site", "target_domain"),
    ("profile_mode", "profile_mode"),
    ("sensitive_surfaces", "sensitive_surface_flags"),
];

const COLUMNS: &str = "request_id, harness, policy_action, status, resolution_action, \
     created_at, browser_intent_json";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    guard_home: String,
    request_id: String,
}

struct StoredRow {
    request_id: String,
    cells: [Option<String>; 5],
    intent: Option<String>,
}

pub(crate) fn run_command(bytes: &[u8]) -> Value {
    let Ok(request) = serde_json::from_slice::<Request>(bytes) else {
        return refusal("request_invalid", "The request was not understood.");
    };
    let request_id = request.request_id.trim();
    if !valid_request_id(request_id) {
        return refusal("request_id_invalid", "That is not an approval request id.");
    }
    let guard_home = Path::new(&request.guard_home);
    if !guard_home.is_absolute() {
        return refusal(
            "guard_home_invalid",
            "The Guard home must be an absolute path.",
        );
    }
    let row = match read_row(guard_home, request_id) {
        Ok(Some(row)) => row,
        Ok(None) if request_id == LAST => {
            return refusal("request_not_found", "No browser approval is stored yet.");
        }
        Ok(None) => return refusal("request_not_found", "No approval has that request id."),
        Err(()) => return refusal("store_unavailable", "The Guard store could not be read."),
    };
    explain(&row)
}

fn valid_request_id(request_id: &str) -> bool {
    !request_id.is_empty()
        && request_id.len() <= REQUEST_ID_MAX_BYTES
        && request_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

fn read_row(guard_home: &Path, request_id: &str) -> Result<Option<StoredRow>, ()> {
    let Some(connection) = open_read_only(&guard_home.join(STORE_FILE_NAME)).map_err(|_| ())?
    else {
        return Ok(None);
    };
    if !table_exists(&connection, "approval_requests").map_err(|_| ())? {
        return Ok(None);
    }
    let row = if request_id == LAST {
        connection
            .query_row(
                &format!(
                    "select {COLUMNS} from approval_requests \
                     where browser_intent_json is not null \
                     order by created_at desc, rowid desc limit 1"
                ),
                [],
                stored_row,
            )
            .optional()
    } else {
        connection
            .query_row(
                &format!("select {COLUMNS} from approval_requests where request_id = ?1"),
                params![request_id],
                stored_row,
            )
            .optional()
    };
    row.map_err(|_| ())
}

fn stored_row(row: &Row<'_>) -> rusqlite::Result<StoredRow> {
    Ok(StoredRow {
        request_id: row.get(0)?,
        cells: [row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?],
        intent: row.get(6)?,
    })
}

fn explain(row: &StoredRow) -> Value {
    let Some(Value::Object(intent)) = row
        .intent
        .as_deref()
        .and_then(|text| serde_json::from_str::<Value>(text).ok())
    else {
        return refusal(
            "not_a_browser_call",
            "That approval is not a browser call, so there is no browser reason to explain.",
        );
    };
    let [harness, policy_action, status, resolution, created_at] = &row.cells;
    let codes = reason_codes(&intent);
    let mut reasons = Vec::new();
    let mut other_codes = Vec::new();
    for code in &codes {
        match why_text(code) {
            Some(text) => reasons.push(json!({
                "code": code,
                "why": text.why,
                "quieter": text.quieter,
                "source": format!("{INTENT_SOURCE}.risk_categories"),
            })),
            None => other_codes.push(code.clone()),
        }
    }
    json!({
        "ok": true,
        "request_id": row.request_id,
        "harness": shown(harness.as_deref()),
        "created_at": shown(created_at.as_deref()),
        "status": shown(status.as_deref()),
        "resolution": shown(resolution.as_deref()),
        "rule": {
            "action": shown(policy_action.as_deref()),
            "source": "approval_requests.policy_action",
        },
        "facts": facts(&intent),
        "reasons": reasons,
        "other_codes": other_codes,
    })
}

/// The stored risk categories that are plain codes, in stored order, without repeats.
fn reason_codes(intent: &Map<String, Value>) -> Vec<String> {
    let mut codes: Vec<String> = Vec::new();
    let stored = intent.get("risk_categories").and_then(Value::as_array);
    for code in stored.into_iter().flatten().filter_map(Value::as_str) {
        let plain = (1..=64).contains(&code.len())
            && code.bytes().all(|byte| byte.is_ascii_lowercase() || byte == b'_');
        if plain && !codes.iter().any(|seen| seen == code) {
            codes.push(code.to_owned());
        }
    }
    codes
}

fn facts(intent: &Map<String, Value>) -> Vec<Value> {
    let mut facts = Vec::new();
    for (name, field) in FACT_FIELDS {
        let value = match intent.get(field) {
            Some(Value::String(text)) => shown(Some(text)),
            Some(Value::Array(items)) => {
                let items: Vec<Value> = items
                    .iter()
                    .filter_map(Value::as_str)
                    .take(MAX_LIST_ITEMS)
                    .map(|text| shown(Some(text)))
                    .filter(|item| !item.is_null())
                    .collect();
                if items.is_empty() {
                    Value::Null
                } else {
                    Value::Array(items)
                }
            }
            _ => Value::Null,
        };
        if !value.is_null() {
            let source = format!("{INTENT_SOURCE}.{field}");
            facts.push(json!({"name": name, "value": value, "source": source}));
        }
    }
    facts
}

/// A stored text as shown: trimmed, without control characters and cut to a bounded length.
/// Empty text is `null`.
fn shown(text: Option<&str>) -> Value {
    let cleaned: String = text
        .unwrap_or_default()
        .chars()
        .filter(|character| !character.is_control())
        .take(FACT_MAX_CHARS)
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        Value::Null
    } else {
        Value::String(cleaned.to_owned())
    }
}

fn refusal(code: &str, message: &str) -> Value {
    json!({"ok": false, "error": {"code": code, "message": message}})
}

#[cfg(test)]
#[path = "browser_why_command_tests.rs"]
mod tests;
