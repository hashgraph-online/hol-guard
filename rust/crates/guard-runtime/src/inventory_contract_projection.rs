//! Project an already-redacted inventory snapshot into the public wire
//! contract, preserving Python dictionary order and scalar types.
//! The serializer advertises this route only for supported CPython callers.
use std::collections::HashMap;

use guard_command::inventory_contract::{
    _snake_to_camel_case_key, redaction_report_fields, FREE_FORM_RECORD_KEYS,
    INVENTORY_DATETIME_KEYS, OPTIONAL_ONLY_CONTRACT_KEYS,
};

use crate::pyjson::PyVal;

#[path = "inventory_contract_projection_datetime.rs"]
mod timestamp;

fn redaction_report(value: &PyVal) -> PyVal {
    let (raw, fields) =
        redaction_report_fields(|key| value.get(key).filter(|item| !matches!(item, PyVal::Null)));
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
    value
        .as_str()
        .and_then(|text| timestamp::normalize(text, mapped))
        .map(PyVal::Str)
        .unwrap_or_else(|| value.clone())
}

pub(super) fn project(value: &PyVal, mapped: bool) -> PyVal {
    match value {
        PyVal::List(items) => PyVal::List(items.iter().map(|item| project(item, mapped)).collect()),
        PyVal::Dict(entries) => {
            let mut result: Vec<(String, PyVal)> = Vec::with_capacity(entries.len());
            let mut places = HashMap::<String, usize>::with_capacity(entries.len());
            for (key, item) in entries {
                let key = _snake_to_camel_case_key(key);
                if OPTIONAL_ONLY_CONTRACT_KEYS.contains(&key.as_str())
                    && matches!(item, PyVal::Null)
                {
                    continue;
                }
                let normalized = match key.as_str() {
                    field if FREE_FORM_RECORD_KEYS.contains(&field) => item.clone(),
                    "redactionReport" => redaction_report(item),
                    field if INVENTORY_DATETIME_KEYS.contains(&field) => datetime(item, mapped),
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
        if !super::ascii_keys(&parsed.value) {
            // The supported runtime route rejects non-ASCII keys before
            // projection. Preserve the historical row for host compatibility.
            assert_eq!(row["name"], "unicode_keys");
            continue;
        }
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
