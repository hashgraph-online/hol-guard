//! Bounded structural decoder for postorder parser observations. All values
//! retain their exact types and ownership; only interned strings may be reused.
use serde_json::{Map, Value};

const INVALID: &str = "invalid scanner Python fact arena";
const MAX_DEPTH: usize = 2048;
const MAX_EXPANDED_STRINGS: usize = 128 * 1024 * 1024;

type Slot = Option<(Value, usize)>;

fn child(slots: &mut [Slot], index: &Value) -> Result<(Value, usize), &'static str> {
    let index = index
        .as_u64()
        .and_then(|value| usize::try_from(value).ok())
        .ok_or(INVALID)?;
    // Only earlier, singly owned children have a live slot.
    slots.get_mut(index).and_then(Option::take).ok_or(INVALID)
}

fn atom<'a>(
    strings: &'a [String],
    token: &Value,
    remaining: &mut usize,
) -> Result<&'a str, &'static str> {
    let index = token
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(INVALID)?;
    let text = strings.get(index).ok_or(INVALID)?;
    *remaining = remaining.checked_sub(text.len()).ok_or(INVALID)?;
    Ok(text)
}

pub(super) fn decode(
    rows: Vec<(String, Value)>,
    strings: Vec<String>,
    source_chars: usize,
) -> Result<Value, &'static str> {
    if source_chars > 128 * 1024
        || rows.is_empty()
        || strings.len() > rows.len().saturating_mul(2)
        || rows.len()
            > source_chars
                .checked_mul(64)
                .and_then(|n| n.checked_add(256))
                .ok_or(INVALID)?
    {
        return Err(INVALID);
    }
    let budget =
        MAX_EXPANDED_STRINGS.min(source_chars.saturating_mul(512).saturating_add(1024 * 1024));
    // Charge the original table as well as each owned expansion. Unreferenced
    // entries cannot reserve arbitrary memory outside the source-derived bound.
    let mut remaining = strings
        .iter()
        .try_fold(budget, |left, text| left.checked_sub(text.len()))
        .ok_or(INVALID)?;
    let mut slots: Vec<Slot> = Vec::with_capacity(rows.len());
    for (kind, payload) in rows {
        let mut depth = 1;
        let value = match (kind.as_str(), payload) {
            ("v", value @ (Value::Null | Value::Bool(_))) => value,
            ("s", token) => Value::String(atom(&strings, &token, &mut remaining)?.to_owned()),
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
                    let key = atom(&strings, &pair[0], &mut remaining)?;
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
            ("s".into(), json!(0)),
            ("v".into(), json!(2)),
            ("a".into(), json!([0, 1])),
            ("o".into(), json!([[1, 2]])),
        ];
        assert_eq!(
            decode(rows, vec!["x".into(), "values".into()], 10).unwrap(),
            json!({"values":["x",2]})
        );
    }
    #[test]
    fn validates_string_indices_and_expansion() {
        assert!(decode(vec![("s".into(), json!(1))], vec!["x".into()], 1).is_err());
        assert!(decode(
            vec![("s".into(), json!(0))],
            vec!["x".repeat(2 * 1024 * 1024)],
            1
        )
        .is_err());
    }

    #[test]
    fn charges_unused_strings_and_repeated_expansions() {
        // Even though the scalar never reads an atom, the table is charged.
        assert!(decode(
            vec![("v".into(), json!(null))],
            vec!["x".repeat(2 * 1024 * 1024)],
            1,
        )
        .is_err());
        let rows = vec![
            ("s".into(), json!(0)),
            ("s".into(), json!(0)),
            ("a".into(), json!([0, 1])),
        ];
        assert!(decode(rows, vec!["x".repeat(400 * 1024)], 1).is_err());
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
                ("o".into(), json!([[0, 0], [0, 1]])),
            ],
        ] {
            assert!(decode(rows, vec!["x".into()], 10).is_err());
        }
    }
}
