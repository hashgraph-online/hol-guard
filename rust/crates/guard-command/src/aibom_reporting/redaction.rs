use super::*;

/// The single native accumulator for inventory and report redaction summaries.
#[derive(Default, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RedactionReport {
    raw_values_included: bool,
    redacted_fields: BTreeSet<String>,
    symlink_items: u64,
    snapshots: u64,
}

impl RedactionReport {
    pub fn observe_snapshot(&mut self, raw: bool, fields: impl IntoIterator<Item = String>) {
        self.raw_values_included |= raw;
        self.redacted_fields.extend(fields);
        self.snapshots += 1;
    }

    pub fn observe_item(&mut self, source_of_truth: bool, source_links: bool) {
        if source_of_truth || source_links {
            self.symlink_items += 1;
        }
    }

    pub fn valid_state(&self) -> bool {
        self.snapshots <= 1_000_000 && self.symlink_items <= 1_000_000_000
    }

    pub fn into_map(self) -> Map<String, Value> {
        Map::from_iter([
            ("rawValuesIncluded".into(), json!(self.raw_values_included)),
            ("redactedFields".into(), json!(self.redacted_fields)),
            ("symlinkItems".into(), json!(self.symlink_items)),
            ("snapshots".into(), json!(self.snapshots)),
        ])
    }
}

/// Aggregate the same observations used by the standalone projection.
pub fn _aggregate_redaction_report(
    snapshots: &[GuardAgentInventorySnapshot],
) -> Map<String, Value> {
    let mut result = RedactionReport::default();
    for snapshot in snapshots {
        let report = &snapshot.redaction_report;
        let raw = report.get("rawSecretsIncluded").and_then(Value::as_bool) == Some(true);
        let fields = report.get("redactedFields").and_then(Value::as_array);
        result.observe_snapshot(raw, fields.into_iter().flatten().map(value_display));
        for item in &snapshot.items {
            result.observe_item(
                item.metadata
                    .get("sourceOfTruth")
                    .is_some_and(Value::is_object),
                item.metadata
                    .get("sourceLinks")
                    .and_then(Value::as_array)
                    .is_some_and(|l| !l.is_empty()),
            );
        }
    }
    result.into_map()
}

/// str(field) — callers project non-string display values before transport.
pub(super) fn value_display(value: &Value) -> String {
    match value.as_str() {
        Some(s) => s.to_string(),
        None => value.to_string(),
    }
}
