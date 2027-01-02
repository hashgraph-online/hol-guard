//! Bounded structural decoder for postorder parser observations. All values
//! retain their exact types and ownership; no references may be reused.
use serde_json::{Map, Value};

const INVALID: &str = "invalid scanner Python fact arena";
const MAX_DEPTH: usize = 2048;

type Slot = Option<(Value, usize)>;

fn child(slots: &mut [Slot], index: &Value) -> Result<(Value, usize), &'static str> {
    let index = index
        .as_u64()
        .and_then(|value| usize::try_from(value).ok())
        .ok_or(INVALID)?;
    // Only earlier, singly owned children have a live slot.
    slots.get_mut(index).and_then(Option::take).ok_or(INVALID)
}

pub(super) fn decode(
    rows: Vec<(String, Value)>,
    source_chars: usize,
) -> Result<Value, &'static str> {
    if source_chars > 128 * 1024
        || rows.is_empty()
        || rows.len()
            > source_chars
                .checked_mul(64)
                .and_then(|n| n.checked_add(256))
                .ok_or(INVALID)?
    {
        return Err(INVALID);
    }
    let mut slots: Vec<Slot> = Vec::with_capacity(rows.len());
    for (kind, payload) in rows {
        let mut depth = 1;
        let value = match (kind.as_str(), payload) {
            ("v", value @ (Value::Null | Value::Bool(_) | Value::String(_))) => value,
            ("v", value @ Value::Number(_))
                if value.as_i64().is_some() || value.as_u64().is_some() =>
            {
                value
            }
            ("a", Value::Array(indices)) => {
                let mut values = Vec::with_capacity(indices.len());
                for index in &indices {
                    let (value, child_depth) = child(&mut slots, index)?;
                    depth = depth.max(child_depth.checked_add(1).ok_or(INVALID)?);
                    if depth > MAX_DEPTH {
                        return Err(INVALID);
                    }
                    values.push(value);
                }
                Value::Array(values)
            }
            ("o", Value::Array(entries)) => {
                let mut object = Map::new();
                for entry in &entries {
                    let pair = entry.as_array().filter(|p| p.len() == 2).ok_or(INVALID)?;
                    let key = pair[0].as_str().ok_or(INVALID)?;
                    let (value, child_depth) = child(&mut slots, &pair[1])?;
                    depth = depth.max(child_depth.checked_add(1).ok_or(INVALID)?);
                    if depth > MAX_DEPTH || object.insert(key.to_owned(), value).is_some() {
                        return Err(INVALID);
                    }
                }
                Value::Object(object)
            }
            _ => return Err(INVALID),
        };
        slots.push(Some((value, depth)));
    }
    let (value, _) = slots.pop().and_then(|v| v).ok_or(INVALID)?;
    if slots.iter().any(Option::is_some) {
        return Err(INVALID);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn preserves_exact_tree_and_discards_no_atoms() {
        let rows = vec![
            ("v".into(), json!("x")),
            ("v".into(), json!(2)),
            ("a".into(), json!([0, 1])),
            ("o".into(), json!([["values", 2]])),
        ];
        assert_eq!(decode(rows, 10).unwrap(), json!({"values":["x",2]}));
    }
    #[test]
    fn refuses_cycles_aliases_orphans_and_duplicate_keys() {
        for rows in [
            vec![("a".into(), json!([0]))],
            vec![("v".into(), json!(1)), ("a".into(), json!([0, 0]))],
            vec![("v".into(), json!(1)), ("v".into(), json!(2))],
            vec![
                ("v".into(), json!(1)),
                ("v".into(), json!(2)),
                ("o".into(), json!([["x", 0], ["x", 1]])),
            ],
        ] {
            assert!(decode(rows, 10).is_err());
        }
    }
}
