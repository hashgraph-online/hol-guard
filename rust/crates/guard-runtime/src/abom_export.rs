//! Pure, bounded rendering of the existing local artifact inventory export.

use std::fmt::Write as _;

use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

pub(crate) const COMMAND: &str = "abom-export-fragment";
pub(crate) const FEATURE: &str = "abom-export-fragment-v1";

const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;
const MAX_ROWS: usize = 4096;
const HEADER: &str = concat!(
    "# HOL Guard ABOM\n\n",
    "| Artifact | Harness | Type | Scope | Verdict | Present | Last changed |\n",
    "| --- | --- | --- | --- | --- | --- | --- |\n",
);
const INVALID: &str = "native_abom_export_frame_invalid";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    header: bool,
    rows: Vec<Row>,
}

#[derive(Deserialize)]
struct Row(String, String, String, String, String, bool, Option<String>);

pub(crate) fn run(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() >= MAX_FRAME_BYTES {
        return Err(INVALID.to_owned());
    }
    let request: Request = serde_json::from_slice(bytes).map_err(|_| INVALID.to_owned())?;
    if request.schema != FEATURE || request.rows.len() > MAX_ROWS {
        return Err(INVALID.to_owned());
    }
    let mut markdown = if request.header {
        HEADER.to_owned()
    } else {
        String::new()
    };
    let mut verdicts = Vec::with_capacity(request.rows.len());
    for Row(name, harness, kind, scope, action, present, changed) in request.rows {
        // Inventory already canonicalizes this field; bounding the only
        // value repeated in the reply closes the row-size proof.
        if action.len() > 18
            || !action
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
        {
            return Err(INVALID.to_owned());
        }
        let verdict = if action.is_empty() {
            "unknown".to_owned()
        } else {
            action
        };
        let present = if present { "yes" } else { "no" };
        let changed = changed
            .as_deref()
            .filter(|text| !text.is_empty())
            .unwrap_or("never");
        // This is the legacy literal table, not the richer AIBOM renderer.
        // Do not escape pipes, wrap text, strip whitespace, or round-trip raw inventory.
        let _ = writeln!(
            markdown,
            "| {name} | {harness} | {kind} | {scope} | {verdict} | {present} | {changed} |"
        );
        verdicts.push(verdict);
    }
    let bytes = serde_json::to_vec(&json!({
        "schema": FEATURE,
        "request_sha256": hex::encode(Sha256::digest(bytes)),
        "row_count": verdicts.len(),
        "verdicts": verdicts,
        "markdown": markdown,
    }))
    .map_err(|_| INVALID.to_owned())?;
    // The stdio adapter writes one trailing LF.
    if bytes.len() >= MAX_FRAME_BYTES {
        return Err(INVALID.to_owned());
    }
    Ok(bytes)
}

#[cfg(test)]
#[path = "abom_export_tests.rs"]
mod tests;
