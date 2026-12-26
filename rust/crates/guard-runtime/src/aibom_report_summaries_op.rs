//! `AibomReportSummaries` — resident op that counts an AIBOM report's layers,
//! trust coverage and drift.
//!
//! Python held a second copy of this grammar: which item kinds land in which
//! layer, when a source link counts and when a source of truth counts in its
//! place, which kinds are eligible for trust coverage and what makes a score
//! low, which drift states are totalled and what makes an item high risk. All
//! of it already lived in `aibom_reporting::summarize_aibom_layers`, so the
//! caller now sends the rows and reads the three summaries it answers with.

use guard_command::aibom_reporting::{
    summarize_aibom_layers, GuardAgentInventorySnapshot, InventoryDrift, InventoryItem,
    _aggregate_redaction_report, markdown_cell_fragment, markdown_parts,
};
use guard_contracts::{
    AibomReportCellFragmentV1, AibomReportPresentationV1, AibomReportSummariesRequestV1,
    AibomReportSummariesResultV1, AibomSummarySnapshotV1, AIBOM_REPORT_SUMMARIES_MAX_REQUEST_BYTES,
    AIBOM_REPORT_SUMMARIES_MAX_ROWS, AIBOM_REPORT_SUMMARIES_REQUEST_SCHEMA,
    AIBOM_REPORT_SUMMARIES_RESULT_SCHEMA,
};
use serde_json::{json, Map, Value};

use crate::package_authority_op::request_digest_with_limit;

fn invalid() -> String {
    "native_aibom_report_summaries_invalid".to_owned()
}

/// Rebuild the snapshot the grammar reads from the projection on the wire.
///
/// The findings and the sources only ever reach the grammar through their
/// length, so the counts stand in for rows the caller never sent.
/// The measured rows a request asks the resident to stand in for, summed over
/// every snapshot. `None` when the sum overflows.
fn measured_rows(snapshots: &[AibomSummarySnapshotV1]) -> Option<u64> {
    snapshots.iter().try_fold(0u64, |total, wire| {
        total
            .checked_add(wire.finding_count)?
            .checked_add(wire.source_count)
    })
}

fn snapshot(wire: &AibomSummarySnapshotV1) -> GuardAgentInventorySnapshot {
    let items = wire
        .items
        .iter()
        .map(|item| {
            let mut metadata = Map::new();
            metadata.insert("trustResolution".to_owned(), item.trust_resolution.clone());
            metadata.insert("sourceLinks".to_owned(), item.source_links.clone());
            metadata.insert("sourceOfTruth".to_owned(), item.source_of_truth.clone());
            InventoryItem {
                item_kind: item.item_kind.clone(),
                risk_level: item.risk_level.clone(),
                drift_state: item.drift_state.clone(),
                metadata,
                ..InventoryItem::default()
            }
        })
        .collect();
    GuardAgentInventorySnapshot {
        items,
        findings: vec![Value::Null; wire.finding_count as usize],
        sources: vec![Value::Null; wire.source_count as usize],
        drift: wire
            .drift_states
            .iter()
            .map(|state| InventoryDrift {
                state: state.clone(),
            })
            .collect(),
        ..GuardAgentInventorySnapshot::default()
    }
}

pub(crate) fn evaluate_aibom_report_summaries(
    request: &AibomReportSummariesRequestV1,
) -> Result<Vec<u8>, String> {
    let request_sha256 =
        request_digest_with_limit(request, AIBOM_REPORT_SUMMARIES_MAX_REQUEST_BYTES)?;
    if request.schema != AIBOM_REPORT_SUMMARIES_REQUEST_SCHEMA {
        return Err("native_aibom_report_summaries_schema_mismatch".to_owned());
    }
    if request.request_id.is_empty() {
        return Err(invalid());
    }
    // Checked before any placeholder row is built: many compact snapshots
    // must not add up to more rows than one request may stand in for.
    if measured_rows(&request.snapshots).is_none_or(|rows| rows > AIBOM_REPORT_SUMMARIES_MAX_ROWS) {
        return Err(invalid());
    }
    if request.presentation.as_ref().is_some_and(|facts| {
        let rows = facts.markdown_rows.is_some();
        let fragment = facts.cell_fragment.is_some();
        facts.redaction.len() != request.snapshots.len()
            || (facts.rows_only && (!request.snapshots.is_empty() || rows == fragment))
            || (!facts.rows_only && fragment)
    }) {
        return Err(invalid());
    }
    let mut snapshots: Vec<_> = request.snapshots.iter().map(snapshot).collect();
    let (layer_summary, trust, drift) = summarize_aibom_layers(&snapshots, &request.generated_at);
    let mut payload = Map::new();
    if let Some(facts) = &request.presentation {
        payload.insert(
            "presentation".to_owned(),
            project(facts, &mut snapshots, &layer_summary, &trust)?,
        );
    }
    payload.insert("layer_summary".to_owned(), Value::Object(layer_summary));
    payload.insert("trust".to_owned(), Value::Object(trust));
    payload.insert("drift".to_owned(), Value::Object(drift));
    crate::encode_response(&AibomReportSummariesResultV1 {
        schema: AIBOM_REPORT_SUMMARIES_RESULT_SCHEMA.to_owned(),
        request_id: request.request_id.clone(),
        request_sha256,
        status: "ok".to_owned(),
        code: "ok".to_owned(),
        payload: Some(Value::Object(payload)),
    })
}

fn project(
    facts: &AibomReportPresentationV1,
    snapshots: &mut [GuardAgentInventorySnapshot],
    layer: &Map<String, Value>,
    trust: &Map<String, Value>,
) -> Result<Value, String> {
    for (snapshot, redaction) in snapshots.iter_mut().zip(&facts.redaction) {
        snapshot.redaction_report = Map::from_iter([
            (
                "rawSecretsIncluded".to_owned(),
                json!(redaction.raw_values_included),
            ),
            ("redactedFields".to_owned(), json!(redaction.field_names)),
        ]);
    }
    let markdown = if let Some(cell) = &facts.cell_fragment {
        Some(json!({"header": "", "body": render_cell_fragment(cell)?, "footer": ""}))
    } else if let Some(rows) = &facts.markdown_rows {
        let artifacts: Vec<_> = rows
            .iter()
            .map(|row| {
                let [name, harness, kind, scope, verdict] = &row.cells;
                json!({
                    "artifact_name": name, "harness": harness, "artifact_type": kind,
                    "source_scope": scope, "trust_verdict": verdict, "present": row.present
                })
            })
            .collect();
        let payload = Map::from_iter([
            ("layer_summary".to_owned(), Value::Object(layer.clone())),
            ("trust_summary".to_owned(), Value::Object(trust.clone())),
            ("artifacts".to_owned(), Value::Array(artifacts)),
        ]);
        let (header, body, footer) = markdown_parts(&payload);
        // HTML/entity and framing escapes expand text. Inspect only bounded
        // pages and reject an oversized response before committing any output.
        if body.len() > AIBOM_REPORT_SUMMARIES_MAX_REQUEST_BYTES {
            return Err("native_aibom_report_summaries_presentation_too_large".to_owned());
        }
        Some(if facts.rows_only {
            json!({"header": "", "body": body, "footer": ""})
        } else {
            json!({"header": header, "body": body, "footer": footer})
        })
    } else {
        None
    };
    Ok(json!({
        "redaction_report": _aggregate_redaction_report(snapshots),
        "markdown": markdown
    }))
}

fn render_cell_fragment(cell: &AibomReportCellFragmentV1) -> Result<String, String> {
    // The production client uses at most 16,385 Unicode scalars. Reserve
    // enough room for multi-byte UTF-8, reject oversize before expanding.
    if cell.column >= 5 || cell.text.len() > 128 * 1024 {
        return Err(invalid());
    }
    let mut output = String::new();
    if cell.column == 0 && cell.first {
        output.push_str("| ");
    }
    output.push_str(&markdown_cell_fragment(&cell.text, cell.last));
    if cell.last {
        output.push_str(" | ");
        if cell.column == 4 {
            output.push_str(if cell.present { "yes |\n" } else { "no |\n" });
        }
    }
    Ok(output)
}

#[cfg(test)]
#[path = "aibom_report_summaries_op_tests.rs"]
mod tests;
