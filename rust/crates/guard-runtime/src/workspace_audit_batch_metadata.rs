//! Pure report reduction for the bounded envelopes of a local workspace audit.

use std::collections::HashSet;

use serde_json::{json, Map, Value};

const INVALID: &str = "native_workspace_audit_batch_metadata_invalid";
const MAX_BYTES: usize = 512 * 1024;
const MAX_BATCHES: usize = 1024;

fn rank(row: &Map<String, Value>) -> u8 {
    match row.get("decision").and_then(Value::as_str) {
        Some("allow") => 0,
        Some("warn") => 2,
        Some("ask") => 3,
        Some("block") => 4,
        _ => 1,
    }
}

pub(crate) fn reduce(evaluations: &[Value]) -> Result<Value, String> {
    if evaluations.len() < 2 || evaluations.len() > MAX_BATCHES {
        return Err(INVALID.to_owned());
    }
    let mut bytes = 0;
    let mut encoded = Vec::new();
    let rows = evaluations
        .iter()
        .map(|value| {
            let row = value
                .as_object()
                .filter(|row| !row.contains_key("packages"))
                .ok_or(INVALID)?;
            encoded.clear();
            guard_contracts::write_canonical_json_with_limit(
                value,
                &mut encoded,
                MAX_BYTES,
                INVALID,
            )?;
            bytes += encoded.len();
            if bytes > MAX_BYTES {
                return Err(INVALID);
            }
            Ok(row)
        })
        .collect::<Result<Vec<_>, &str>>()?;
    let winner = rows.iter().enumerate().fold(0, |best, (index, row)| {
        if rank(row) > rank(rows[best]) {
            index
        } else {
            best
        }
    });
    let mut result = Map::new();
    for (key, value) in rows[winner] {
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
                let mut identity = Vec::new();
                guard_contracts::write_canonical_json_with_limit(
                    entry,
                    &mut identity,
                    MAX_BYTES,
                    INVALID,
                )?;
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
            reduce(&rows).unwrap(),
            json!({
                "winner":1,
                "metadata":{"decision":"block","explanation":"first","why":[{"code":"sample","level":"low"},{"code":"other"}],"refresh":true}
            })
        );
    }

    #[test]
    fn package_lists_never_cross_the_metadata_wire() {
        let rows = [json!({"packages":[]}), json!({"decision":"monitor"})];
        assert_eq!(reduce(&rows).unwrap_err(), INVALID);
    }
}
