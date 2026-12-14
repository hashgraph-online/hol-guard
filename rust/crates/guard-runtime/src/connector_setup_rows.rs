//! `connector_setup_rows` runner-authority kind: the connectors Protect shows
//! and which of them still need setup.
//!
//! `hol-guard mcp list`, `status` and `doctor` count the same connectors the
//! local dashboard does. The caller lists the stored connectors; this kind
//! applies the Protect workspace filter and the dashboard's needs-review rule,
//! so a connector that needs setup is counted once everywhere.
//!
//! Request: `{"items": [listed connector, ...]}`.
//!
//! Answer: `{"rows": [{cli_id, name, surface, state, source_label,
//! remote_origin, needs_setup, declared_sources}, ...]}` in listing order. A
//! listed connector without a string id, name or surface has no row.

use std::fmt::Write as _;

use serde_json::{json, Map, Value};

use crate::guard_config_coerce::python_truthy;
use crate::runner_authority_op::ERR_RESPONSE_TOO_LARGE;

const ERR_INVALID: &str = "native_runner_authority_invalid";
const SETUP_SURFACES: [&str; 2] = ["mcp", "cli"];

pub(crate) fn dispatch(args: &Value) -> Result<Value, &'static str> {
    let object = args.as_object().ok_or(ERR_INVALID)?;
    if object.len() != 1 {
        return Err(ERR_INVALID);
    }
    Ok(json!({ "rows": setup_rows(object.get("items"))? }))
}

fn setup_rows(items: Option<&Value>) -> Result<Vec<Value>, &'static str> {
    let items = items.and_then(Value::as_array).ok_or(ERR_INVALID)?;
    Ok(items
        .iter()
        .map(|item| item.as_object().ok_or(ERR_INVALID))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|item| in_workspace(item))
        .filter_map(row)
        .collect())
}

pub(crate) const MCP_REPORT_FEATURE: &str = "connector-mcp-report-v1";

const MCP_STATUSES: [&str; 3] = ["needs_setup", "allowed", "blocked"];

/// Pure report on Protect's existing rows; does not discover connectors,
/// change a grant, or contact the optional dashboard.
pub(crate) fn mcp_report(args: &Value) -> Result<Value, &'static str> {
    mcp_report_with_link_budget(args, crate::MAX_NATIVE_RESPONSE_BYTES)
}

fn reserve_link_bytes(remaining: &mut usize, bytes: usize) -> Result<(), &'static str> {
    *remaining = remaining.checked_sub(bytes).ok_or(ERR_RESPONSE_TOO_LARGE)?;
    Ok(())
}

fn unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

fn mcp_report_with_link_budget(
    args: &Value,
    mut link_budget: usize,
) -> Result<Value, &'static str> {
    let object = args.as_object().ok_or(ERR_INVALID)?;
    let generated_at = object
        .get("generated_at")
        .and_then(Value::as_str)
        .ok_or(ERR_INVALID)?;
    let base = match object.get("dashboard_url") {
        Some(Value::Null) => None,
        Some(Value::String(url)) => (!url.is_empty()).then(|| url.trim_end_matches('/')),
        _ => return Err(ERR_INVALID),
    };
    if object.len() != 3 {
        return Err(ERR_INVALID);
    }
    let protect_url = if let Some(base) = base {
        reserve_link_bytes(
            &mut link_budget,
            base.len().saturating_add("/extensions".len()),
        )?;
        Some(format!("{base}/extensions"))
    } else {
        None
    };
    let mut counts = [0usize; 3];
    let mut listed = Vec::new();
    for row in setup_rows(object.get("items"))? {
        if row["surface"].as_str() != Some("mcp") {
            continue;
        }
        let status = if row["needs_setup"].as_bool() == Some(true) {
            "needs_setup"
        } else {
            row["state"].as_str().ok_or(ERR_INVALID)?
        };
        let Some(rank) = MCP_STATUSES.iter().position(|item| *item == status) else {
            continue;
        };
        let cli_id = row["cli_id"].as_str().ok_or(ERR_INVALID)?;
        let name = row["name"].as_str().ok_or(ERR_INVALID)?;
        let setup_url = if let Some(url) = protect_url.as_deref() {
            // These are the only amplified fields. Reserve raw link bytes
            // before cloning the base or allocating the escaped identifier.
            // The reply encoder still accounts for JSON escaping and framing.
            let bytes = cli_id.bytes().fold(
                url.len().saturating_add("/local-cli/".len()),
                |used, byte| used.saturating_add(if unreserved(byte) { 1 } else { 3 }),
            );
            reserve_link_bytes(&mut link_budget, bytes)?;
            let mut link = String::with_capacity(bytes);
            link.push_str(url);
            link.push_str("/local-cli/");
            for byte in cli_id.bytes() {
                if unreserved(byte) {
                    link.push(char::from(byte));
                } else {
                    let _ = write!(link, "%{byte:02X}");
                }
            }
            Some(link)
        } else {
            None
        };
        counts[rank] += 1;
        listed.push((
            rank,
            name.to_lowercase(),
            cli_id.to_owned(),
            json!({
                "cli_id": cli_id,
                "name": name,
                "status": status,
                "source_label": row["source_label"],
                "remote_origin": row["remote_origin"],
                "declared_sources": row["declared_sources"],
                "setup_url": setup_url,
            }),
        ));
    }
    // Stable ordering preserves the original response when all keys tie.
    listed.sort_by(|left, right| (&left.0, &left.1, &left.2).cmp(&(&right.0, &right.1, &right.2)));
    let items: Vec<_> = listed.into_iter().map(|(_, _, _, item)| item).collect();
    Ok(json!({
        "generated_at": generated_at,
        "kind": "mcp",
        "count": items.len(),
        "counts": {
            "needs_setup": counts[0],
            "allowed": counts[1],
            "blocked": counts[2],
        },
        "protect_url": protect_url,
        "items": items,
    }))
}

/// The dashboard's Protect workspace filter, without catalog seeds.
fn in_workspace(item: &Map<String, Value>) -> bool {
    item.get("state").and_then(Value::as_str) != Some("unset")
        || (item.get("suggestable") == Some(&Value::Bool(true))
            && item
                .get("surface")
                .and_then(Value::as_str)
                .is_some_and(|surface| SETUP_SURFACES.contains(&surface)))
}

/// The dashboard's needs-review rule for one listed connector.
fn needs_setup(item: &Map<String, Value>) -> bool {
    if item.get("stale") == Some(&Value::Bool(true))
        || item.get("state").and_then(Value::as_str) == Some("unset")
    {
        return true;
    }
    let Some(catalog) = item.get("mcp_catalog").and_then(Value::as_object) else {
        return false;
    };
    let changed = catalog
        .get("changes")
        .and_then(Value::as_object)
        .is_some_and(|changes| {
            python_truthy(changes.get("added")) || python_truthy(changes.get("changed"))
        });
    catalog.get("stale") == Some(&Value::Bool(true))
        || catalog.get("complete") == Some(&Value::Bool(false))
        || changed
}

fn row(item: &Map<String, Value>) -> Option<Value> {
    let cli_id = item.get("cli_id")?.as_str()?;
    let name = if python_truthy(item.get("display_name")) {
        item.get("display_name")
    } else {
        item.get("name")
    };
    let name = name?.as_str()?;
    let surface = item.get("surface")?.as_str()?;
    let label = |key: &str| {
        item.get(key)
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
    };
    let declared = item
        .get("declared_sources")
        .and_then(Value::as_array)
        .map(|values| values.iter().filter_map(Value::as_str).collect::<Vec<_>>())
        .unwrap_or_default();
    Some(json!({
        "cli_id": cli_id,
        "name": name,
        "surface": surface,
        "state": item.get("state").and_then(Value::as_str).unwrap_or("unset"),
        "source_label": label("source_label"),
        "remote_origin": label("remote_origin"),
        "needs_setup": needs_setup(item),
        "declared_sources": declared,
    }))
}

#[cfg(test)]
#[path = "connector_setup_rows_tests.rs"]
mod tests;
