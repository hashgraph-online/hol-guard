//! One-shot request protocol for a stored AIBOM export batch. The protocol
//! returns no report rows until all local trust requests for that batch have
//! been answered against the same exact input and the same observed paths.

use serde::Deserialize;
use serde_json::{json, Value};

use crate::aibom_stored_export_batch::{Batch, MAX_BATCH_BYTES};

pub(crate) const COMMAND: &str = "aibom-stored-export";
pub(crate) const FEATURE: &str = "native-aibom-stored-export-v1";
const SCHEMA: &str = "guard.aibom-stored-export.v1";
const MAX_ENVELOPE_BYTES: usize = 3 * MAX_BATCH_BYTES;
const MAX_REPLY_BYTES: usize = 2 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    schema: String,
    action: Action,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Prepare {
        batch: String,
    },
    Complete {
        batch: String,
        binding: String,
        evidence: Vec<Evidence>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    index: usize,
    metadata: String,
}

pub(crate) fn answer(bytes: &[u8]) -> Value {
    let result = evaluate(bytes).unwrap_or_else(|| reply("unavailable"));
    if serde_json::to_vec(&result).is_ok_and(|encoded| encoded.len() < MAX_REPLY_BYTES) {
        result
    } else {
        reply("output_limit")
    }
}

fn reply(result: &str) -> Value {
    json!({"schema": SCHEMA, "result": result})
}

fn evaluate(bytes: &[u8]) -> Option<Value> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Some(reply("input_limit"));
    }
    let input: Wire = serde_json::from_slice(bytes).ok()?;
    if input.schema != SCHEMA {
        return None;
    }
    let (original, completion) = match input.action {
        Action::Prepare { batch } => (batch, None),
        Action::Complete {
            batch,
            binding,
            evidence,
        } => (batch, Some((binding, evidence))),
    };
    let original = original.as_bytes();
    if original.len() > MAX_BATCH_BYTES {
        return Some(reply("input_limit"));
    }
    let batch = Batch::prepare(original).ok()?;
    if let Some((binding, evidence)) = completion {
        if batch.binding(original).ok()? != binding {
            return None;
        }
        let rows = batch
            .finish(evidence.into_iter().map(|item| (item.index, item.metadata)))
            .ok()?;
        return Some(json!({"schema": SCHEMA, "result":"complete", "rows": rows}));
    }
    let needs: Vec<_> = batch
        .requests()
        .map(|(index, artifact)| json!({"index": index, "artifact": artifact}))
        .collect();
    if needs.is_empty() {
        let rows = batch.finish([]).ok()?;
        return Some(json!({"schema": SCHEMA, "result":"complete", "rows": rows}));
    }
    let binding = batch.binding(original).ok()?;
    Some(
        json!({"schema":SCHEMA, "result":"needs_local_trust", "binding":binding, "requests": needs}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn continuation_is_bound_to_both_input_and_observed_row_plan() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join("notes.md");
        std::fs::write(&file, "Synthetic notes").unwrap();
        let example = |name| {
            json!({
               "schema": "guard.aibom-stored-export-batch.v1",
               "cwd": home.path(),"report_home": home.path(),"user_home": home.path(),
               "python_minor":14,"snapshot_items":[],
               "rows":[{"harness":"sample","artifact_id":"notes","artifact_name":name,
                        "artifact_type":"skill_file","config_path":&file,"present":true}]
            })
            .to_string()
        };
        let batch = example("Example");
        let invoke = |action| {
            answer(&serde_json::to_vec(&json!({"schema":SCHEMA,"action":action})).unwrap())
        };
        let first = invoke(json!({"kind":"prepare","batch": &batch}));
        assert_eq!(first["result"], "needs_local_trust");
        assert!(first.get("rows").is_none());
        assert_eq!(first["requests"][0]["index"], 0);
        let next = |original: &str| {
            invoke(json!({
                "kind":"complete","batch":original,"binding":first["binding"],
                "evidence":[{"index":0,"metadata":r#"{"versionInfo":{"label":"sample"}}"#}]
            }))
        };
        assert_eq!(next(&example("Different"))["result"], "unavailable");
        assert_eq!(next(&batch)["rows"][0]["versionInfo"]["label"], "sample");
        std::fs::remove_file(&file).unwrap();
        let stale = next(&batch);
        assert_eq!(stale["result"], "unavailable");
        assert!(stale.get("rows").is_none());
    }
}
