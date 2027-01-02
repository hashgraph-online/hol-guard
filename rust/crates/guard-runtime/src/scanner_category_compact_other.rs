//! Expand bounded finite shape bytes; labels and source text remain outside the wire.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
const LIMIT: usize = 200_000;
const INVALID: &str = "invalid compact category facts";
fn bytes(value: &Value) -> Result<Vec<u8>, &'static str> {
    let encoded = value.as_str().ok_or(INVALID)?;
    if encoded.len() > LIMIT.div_ceil(3) * 4 {
        return Err(INVALID);
    }
    let raw = STANDARD.decode(encoded).map_err(|_| INVALID)?;
    if raw.len() > LIMIT {
        return Err(INVALID);
    }
    Ok(raw)
}
pub(super) fn gemini(mut facts: Value) -> Result<Value, &'static str> {
    let object = facts.as_object_mut().ok_or(INVALID)?;
    for key in ["command_valid", "transport_hardened"] {
        let raw = bytes(object.get(key).ok_or(INVALID)?)?;
        let values = raw
            .into_iter()
            .map(|n| match n {
                0 => Ok(Value::Bool(false)),
                1 => Ok(Value::Bool(true)),
                _ => Err(INVALID),
            })
            .collect::<Result<Vec<_>, _>>()?;
        object.insert(key.into(), Value::Array(values));
    }
    Ok(facts)
}
pub(super) fn marketplace(mut facts: Value) -> Result<Value, &'static str> {
    let object = facts.as_object_mut().ok_or(INVALID)?;
    for (section, field) in [
        ("json", "plugins"),
        ("policy", "plugins"),
        ("sources", "issues"),
    ] {
        let section_value = object
            .get_mut(section)
            .and_then(Value::as_object_mut)
            .ok_or(INVALID)?;
        if section_value.get("status").and_then(Value::as_str) != Some("present") {
            continue;
        }
        let source = section_value.get(field).ok_or(INVALID)?;
        if section == "json" && source.is_null() {
            continue;
        }
        let raw = bytes(source)?;
        let mut rows = Vec::with_capacity(raw.len());
        for n in raw {
            let row = match section {
                "json" => match n {
                    0 => json!({"kind":"not_object"}),
                    1..=6 => {
                        let source = ["not_object", "invalid", "valid"][((n - 1) / 2) as usize];
                        json!({"kind":"object","source":source,"policy_present":(n-1)%2==1})
                    }
                    _ => return Err(INVALID),
                },
                "policy" => match n {
                    0 => json!({"kind":"not_object"}),
                    1..=8 => {
                        json!({"kind":"object","installation":(n-1)&1!=0,"authentication":(n-1)&2!=0,"category":(n-1)&4!=0})
                    }
                    _ => return Err(INVALID),
                },
                "sources" => match n {
                    0 => Value::Null,
                    1..=6 => Value::String(
                        [
                            "invalid_entry",
                            "missing_source",
                            "unsafe_source",
                            "missing_path",
                            "not_dot_relative",
                            "escapes_root",
                        ][(n - 1) as usize]
                            .into(),
                    ),
                    _ => return Err(INVALID),
                },
                _ => return Err(INVALID),
            };
            rows.push(row);
        }
        section_value.insert(field.into(), Value::Array(rows));
    }
    Ok(facts)
}
