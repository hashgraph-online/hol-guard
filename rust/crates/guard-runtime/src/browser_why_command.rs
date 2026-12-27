//! The `browser-why` command behind `hol-guard browser why <request-id|last>` (BPN-T030).
//!
//! It reads one stored browser approval and says why Guard asked: the rule's action, the facts
//! the decision used and the stored field each came from, and for every reason code the plain
//! reason and the smallest grant or setup change that would have kept it quiet. `last` picks the
//! newest stored browser approval. The store is opened read-only; nothing is written or sent,
//! and no saved grant or setting is read as a decision.
//!
//! A step Guard held without asking is explained too: what would have gone where, that nobody was
//! interrupted, and how to let it through. A held web fetch has no browser facts, only that.

use std::path::Path;

use rusqlite::{params, OptionalExtension, Row};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::browser_why_text::why_text;
use crate::guard_store_approval_page_reads::NOT_HELD;
use crate::local_store_read::{open_read_only, table_exists, STORE_FILE_NAME};
use crate::policy_store::workspace_review_request::valid_request_id;

pub(crate) const COMMAND: &str = "browser-why";

/// The word that asks for the newest stored browser approval.
pub(crate) const LAST: &str = "last";

const FACT_MAX_CHARS: usize = 256;
const MAX_LIST_ITEMS: usize = 16;
const INTENT_SOURCE: &str = "approval_requests.browser_intent_json";

/// The stored intent fields shown as facts, with the name each is shown under. A fact with
/// more than one field shows the first one stored: a call that names no domain keeps the site
/// it was checked against, such as the driver's reported page, in `target_origin`.
const FACT_FIELDS: [(&str, &[&str]); 7] = [
    ("driver", &["mcp_server_name"]),
    ("tool", &["mcp_tool_name"]),
    ("intent", &["intent"]),
    ("operation", &["operation"]),
    ("site", &["target_domain", "target_origin"]),
    ("profile_mode", &["profile_mode"]),
    ("sensitive_surfaces", &["sensitive_surface_flags"]),
];

const COLUMNS: &str = "request_id, harness, policy_action, status, resolution_action, \
     created_at, browser_intent_json, risk_summary";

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
    /// What the step was held for, when Guard held it and asked nobody.
    held: Option<String>,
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
                    "select {COLUMNS}, not ({NOT_HELD}) from approval_requests \
                     where browser_intent_json is not null or not ({NOT_HELD}) \
                     order by created_at desc, rowid desc limit 1"
                ),
                [],
                stored_row,
            )
            .optional()
    } else {
        connection
            .query_row(
                &format!(
                    "select {COLUMNS}, not ({NOT_HELD}) from approval_requests \
                     where request_id = ?1"
                ),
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
        cells: [
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
        ],
        intent: row.get(6)?,
        held: if row.get(8)? {
            Some(row.get::<_, Option<String>>(7)?.unwrap_or_default())
        } else {
            None
        },
    })
}

fn explain(row: &StoredRow) -> Value {
    let stored = row.intent.as_deref();
    let intent =
        match stored.and_then(|text| serde_json::from_str::<Value>(text).ok()) {
            Some(Value::Object(intent)) => intent,
            _ if row.held.is_some() => Map::new(),
            _ => return refusal(
                "not_a_browser_call",
                "That approval is not a browser call, so there is no browser reason to explain.",
            ),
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
        "held": row.held.as_deref().map(|summary| held(summary, row)),
        "facts": facts(&intent),
        "reasons": reasons,
        "other_codes": other_codes,
    })
}

/// Why a step was held, and how the person can let it through.
fn held(summary: &str, row: &StoredRow) -> Value {
    let status = row.cells[2].as_deref().unwrap_or_default();
    let change = match crate::browser_holds_routes::outcome(status, row.cells[3].as_deref()) {
        "held" => {
            "Open the Browser area of the dashboard. The step is listed there with \
             Allow once, Always allow and This was wrong."
        }
        "allowed" => "You allowed this step. Ask the agent to do it again if it did not run.",
        "blocked" => {
            "You blocked this step. If that was wrong, ask the agent to do it again, then answer \
             the new step in the Browser area of the dashboard. If you saved a block for it, \
             remove that block first."
        }
        _ => {
            "This step is too old to allow. Ask the agent to do it again, then answer the new \
             step in the Browser area of the dashboard."
        }
    };
    json!({
        "why": shown(Some(crate::browser_leak::sentence(summary))),
        "interrupted": false,
        "change": change,
        "source": "approval_requests.risk_summary",
    })
}

/// The stored risk categories that are plain codes, in stored order, without repeats.
fn reason_codes(intent: &Map<String, Value>) -> Vec<String> {
    let mut codes: Vec<String> = Vec::new();
    let stored = intent.get("risk_categories").and_then(Value::as_array);
    for code in stored.into_iter().flatten().filter_map(Value::as_str) {
        let plain = (1..=64).contains(&code.len())
            && code
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_');
        if plain && !codes.iter().any(|seen| seen == code) {
            codes.push(code.to_owned());
        }
    }
    codes
}

fn facts(intent: &Map<String, Value>) -> Vec<Value> {
    let mut facts = Vec::new();
    for (name, fields) in FACT_FIELDS {
        let Some((field, value)) = fields
            .iter()
            .map(|field| {
                (
                    *field,
                    fact_value(stored_fact(name, intent.get(*field)).as_ref()),
                )
            })
            .find(|(_, value)| !value.is_null())
        else {
            continue;
        };
        let source = format!("{INTENT_SOURCE}.{field}");
        facts.push(json!({"name": name, "value": value, "source": source}));
    }
    facts
}

/// One stored intent field as shown, or `null` when it holds nothing to show.
fn fact_value(stored: Option<&Value>) -> Value {
    match stored {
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
    }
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

/// A stored intent field ready to show. A site loses any user part of its authority first, on
/// the full text, so a long user part cannot outlast the display cut and lose its `@`.
fn stored_fact(name: &str, stored: Option<&Value>) -> Option<Value> {
    match stored {
        // A browser reads a backslash as a path separator, so a site holding one can name a
        // different host than the text before `@` suggests. Show no site rather than guess.
        Some(Value::String(text)) if name == "site" && text.contains('\\') => None,
        Some(Value::String(text)) if name == "site" => Some(Value::String(without_userinfo(text))),
        other => other.cloned(),
    }
}

/// A site with any user part before `@` in its authority removed, so a stored origin that
/// carried sign-in details never shows them.
fn without_userinfo(text: &str) -> String {
    let start = text.find("://").map_or(0, |at| at + 3);
    let end = text[start..]
        .find(['/', '?', '#'])
        .map_or(text.len(), |at| start + at);
    match text[start..end].rfind('@') {
        Some(at) => format!("{}{}", &text[..start], &text[start + at + 1..]),
        None => text.to_owned(),
    }
}

fn refusal(code: &str, message: &str) -> Value {
    json!({"ok": false, "error": {"code": code, "message": message}})
}

#[cfg(test)]
#[path = "browser_why_command_tests.rs"]
mod tests;
