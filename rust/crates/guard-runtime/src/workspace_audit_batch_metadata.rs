//! Pure report reduction for the bounded envelopes of a local workspace audit.

use std::collections::HashSet;

use serde_json::{json, Map, Value};

const INVALID: &str = "native_workspace_audit_batch_metadata_invalid";
const MAX_BYTES: usize = 512 * 1024;
const MAX_BATCHES: usize = 1024;
// One array entry needs at least one byte and a separator. The surrounding
// object and total wire bound ensure no valid collection here needs more.
const MAX_COLLECTION_ITEMS: usize = MAX_BYTES / 2;

fn rank(row: &Map<String, Value>) -> u8 {
    match row.get("decision").and_then(Value::as_str) {
        Some("allow") => 0,
        Some("warn") => 2,
        Some("ask") => 3,
        Some("block") => 4,
        _ => 1,
    }
}

pub(crate) fn reduce(evaluations: &[String]) -> Result<Value, String> {
    if evaluations.len() < 2 || evaluations.len() > MAX_BATCHES {
        return Err(INVALID.to_owned());
    }
    let mut bytes = 0_usize;
    let rows = evaluations
        .iter()
        .map(|encoded| {
            bytes = bytes.saturating_add(encoded.len());
            if bytes > MAX_BYTES {
                return Err(INVALID);
            }
            match crate::strict_json::parse_with_collection_limit(
                encoded.as_bytes(),
                MAX_COLLECTION_ITEMS,
            )
            .map_err(|_| INVALID)?
            {
                Value::Object(row) if !row.contains_key("packages") => Ok(row),
                _ => Err(INVALID),
            }
        })
        .collect::<Result<Vec<_>, &str>>()?;
    let winner = rows.iter().enumerate().fold(0, |best, (index, row)| {
        if rank(row) > rank(&rows[best]) {
            index
        } else {
            best
        }
    });
    let mut result = Map::new();
    for (key, value) in &rows[winner] {
        let combined = if value.is_boolean() {
            Value::Bool(
                rows.iter()
                    .any(|row| row.get(key).and_then(Value::as_bool) == Some(true)),
            )
        } else if value.is_array() {
            let mut seen = HashSet::new();
            let mut entries = Vec::new();
            for entry in rows
                .iter()
                .filter_map(|row| row.get(key).and_then(Value::as_array))
                .flatten()
            {
                // The sorted maps and arbitrary-precision Number lexemes
                // preserve the original JSON identity. The shared hash
                // formatter intentionally is not involved in this comparison.
                let identity = serde_json::to_vec(entry).map_err(|_| INVALID)?;
                if seen.insert(identity) {
                    entries.push(entry.clone());
                }
            }
            Value::Array(entries)
        } else {
            value.clone()
        };
        result.insert(key.clone(), combined);
    }
    Ok(json!({"winner": winner, "metadata": result}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strictest_first_explanation_and_unique_order_match_legacy_reduction() {
        let rows = [
            json!({"decision":"warn","refresh":true,"why":[{"code":"sample","level":"low"}]}),
            json!({"decision":"block","explanation":"first","why":[{"level":"low","code":"sample"}],"refresh":false}),
            json!({"decision":"block","explanation":"later","why":[{"code":"other"}],"ignored":true}),
        ];
        assert_eq!(
            reduce(&rows.map(|row| row.to_string())).unwrap(),
            json!({
                "winner":1,
                "metadata":{"decision":"block","explanation":"first","why":[{"code":"sample","level":"low"},{"code":"other"}],"refresh":true}
            })
        );
    }

    #[test]
    fn report_numbers_keep_the_bound_peer_spelling_and_distinct_json_identity() {
        let rows = [
            r#"{"decision":"warn","reasons":[{"score":591518443304423.2},1,1.0,-0.0]}"#.to_owned(),
            r#"{"decision":"block","reasons":[{"score":591518443304423.2},0.0]}"#.to_owned(),
        ];
        let reply = reduce(&rows).unwrap();
        let reasons = serde_json::to_string(&reply["metadata"]["reasons"]).unwrap();
        assert_eq!(reasons, r#"[{"score":591518443304423.2},1,1.0,-0.0,0.0]"#);
        assert_eq!(reply["winner"], 1);
    }

    #[test]
    fn accepts_small_report_lists_on_both_sides_of_the_default_parser_cap() {
        for count in [4096, 4097] {
            let reasons = (0..count)
                .map(|ordinal| json!({"ordinal": ordinal}))
                .collect::<Vec<_>>();
            let rows = [
                json!({"decision": "block", "reasons": reasons}).to_string(),
                r#"{"decision":"allow","reasons":[{"ordinal":0}]}"#.to_owned(),
            ];
            assert!(rows.iter().map(String::len).sum::<usize>() < MAX_BYTES);
            let reply = reduce(&rows).unwrap();
            let merged = reply["metadata"]["reasons"].as_array().unwrap();
            assert_eq!(merged.len(), count);
            assert_eq!(merged.last().unwrap(), &json!({"ordinal": count - 1}));
        }
    }

    #[test]
    fn rejects_a_report_above_the_total_metadata_byte_bound() {
        let rows = [
            json!({"decision": "block", "label": "x".repeat(MAX_BYTES)}).to_string(),
            r#"{"decision":"allow"}"#.to_owned(),
        ];
        assert_eq!(reduce(&rows).unwrap_err(), INVALID);
    }

    #[test]
    fn rejects_an_invalid_nested_envelope() {
        let rows = [
            r#"{"decision":"warn","decision":"block"}"#.to_owned(),
            r#"{"decision":"allow"}"#.to_owned(),
        ];
        assert_eq!(reduce(&rows).unwrap_err(), INVALID);
    }

    #[test]
    fn package_lists_never_cross_the_metadata_wire() {
        let rows = [json!({"packages":[]}), json!({"decision":"monitor"})];
        assert_eq!(
            reduce(&rows.map(|row| row.to_string())).unwrap_err(),
            INVALID
        );
    }
}
