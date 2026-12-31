//! Project an already-redacted inventory snapshot into the public wire
//! contract, preserving Python dictionary order and scalar types.
//! The serializer advertises this route only for supported CPython callers.
use std::collections::HashMap;

use crate::pyjson::PyVal;

#[path = "inventory_contract_projection_datetime.rs"]
mod timestamp;

const DATETIMES: &[&str] = &[
    "capturedAt",
    "completedAt",
    "firstSeenAt",
    "generatedAt",
    "lastSeenAt",
    "startedAt",
];

fn camel(key: &str) -> String {
    let mut parts = key.split('_');
    let mut out = parts.next().unwrap_or("").to_owned();
    for part in parts {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.extend(first.to_uppercase());
            out.extend(chars);
        }
    }
    out
}

fn redaction_report(value: &PyVal) -> PyVal {
    let first_present = |names: &[&str]| {
        names
            .iter()
            .find_map(|key| value.get(key).filter(|item| !matches!(item, PyVal::Null)))
    };
    let raw = first_present(&[
        "rawSecretsIncluded",
        "raw_secret_values",
        "raw_secrets_included",
    ]);
    let fields = first_present(&["redactedFields", "redacted_fields"]);
    PyVal::Dict(vec![
        (
            "rawSecretsIncluded".into(),
            PyVal::Bool(matches!(raw, Some(PyVal::Bool(true)))),
        ),
        (
            "redactedFields".into(),
            match fields {
                Some(PyVal::List(items)) => PyVal::List(items.clone()),
                _ => PyVal::List(Vec::new()),
            },
        ),
    ])
}

fn datetime(value: &PyVal, mapped: bool) -> PyVal {
    value.as_str()
        .and_then(|text| timestamp::normalize(text, mapped))
        .map(PyVal::Str)
        .unwrap_or_else(|| value.clone())
}

pub(super) fn project(value: &PyVal, mapped: bool) -> PyVal {
    match value {
        PyVal::List(items) => {
            PyVal::List(items.iter().map(|item| project(item, mapped)).collect())
        }
        PyVal::Dict(entries) => {
            let mut result: Vec<(String, PyVal)> = Vec::with_capacity(entries.len());
            let mut places = HashMap::<String, usize>::with_capacity(entries.len());
            for (key, item) in entries {
                let key = camel(key);
                if key == "summary" && matches!(item, PyVal::Null) {
                    continue;
                }
                let normalized = match key.as_str() {
                    "metadata" | "evidence" => item.clone(),
                    "redactionReport" => redaction_report(item),
                    field if DATETIMES.contains(&field) => datetime(item, mapped),
                    _ => project(item, mapped),
                };
                if let Some(position) = places.get(&key) {
                    result[*position].1 = normalized;
                } else {
                    places.insert(key.clone(), result.len());
                    result.push((key, normalized));
                }
            }
            PyVal::Dict(result)
        }
        _ => value.clone(),
    }
}

#[test]
fn historical_inventory_wire_projection() {
    use crate::hook_env_stamp::dumps;
    use crate::pyjson::parse_mapping_lone_surrogates;
    let rows: serde_json::Value =
        serde_json::from_str(include_str!("inventory_contract_projection_oracle.json")).unwrap();
    for row in rows["rows"].as_array().unwrap() {
        let parsed = parse_mapping_lone_surrogates(row["input"].as_str().unwrap()).unwrap();
        assert!(!parsed.collision);
        let mut actual = String::new();
        dumps(
            &project(&parsed.value, parsed.mapped),
            true,
            parsed.mapped,
            &mut actual,
        );
        assert_eq!(actual, row["output"].as_str().unwrap(), "{}", row["name"]);
    }
}
