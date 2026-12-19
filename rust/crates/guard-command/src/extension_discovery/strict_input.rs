//! Read bounded authoring JSON without coercing exact integers to floats.
use guard_runtime_pyjson::{parse_strict_unique, JsonFailure, PyVal, StrictJsonFailure};
use serde_json::Value;

const MAX_BYTES: usize = 1_048_576;
const MAX_DEPTH: usize = 32;
const MAX_NODES: usize = 50_000;
const MAX_INTEGER_DIGITS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputFailure {
    Code(&'static str),
    Nonfinite,
}

impl InputFailure {
    pub fn code(self) -> &'static str {
        match self {
            Self::Code(code) => code,
            Self::Nonfinite => "invalid_json",
        }
    }

    pub fn message(self) -> Option<&'static str> {
        match self {
            Self::Nonfinite => Some("Nonfinite numbers are not valid authoring JSON."),
            Self::Code("invalid_json") => Some("Input is not a supported bounded JSON document."),
            _ => None,
        }
    }
}

pub fn parse_exact_diagnostic(raw: &str) -> Result<PyVal, InputFailure> {
    if raw.len() > MAX_BYTES {
        return Err(InputFailure::Code("input_limit"));
    }
    let parsed = parse_strict_unique(raw, MAX_INTEGER_DIGITS).map_err(|failure| match failure {
        StrictJsonFailure::NonfiniteConstant => InputFailure::Nonfinite,
        StrictJsonFailure::ParserNestingLimit => InputFailure::Code("parser_nesting_limit"),
        StrictJsonFailure::Json(JsonFailure::Duplicate) => InputFailure::Code("duplicate_json_key"),
        StrictJsonFailure::Json(JsonFailure::IntegerLimit) => InputFailure::Code("integer_limit"),
        StrictJsonFailure::Json(JsonFailure::Syntax | JsonFailure::Unrepresentable) => {
            InputFailure::Code("invalid_json")
        }
    })?;
    let mut stack = vec![(&parsed, 0)];
    let mut count = 0;
    while let Some((value, depth)) = stack.pop() {
        count += 1;
        if depth > MAX_DEPTH || count > MAX_NODES {
            return Err(InputFailure::Code("structure_limit"));
        }
        match value {
            PyVal::List(values) => stack.extend(values.iter().map(|value| (value, depth + 1))),
            PyVal::Dict(entries) => {
                count += entries.len();
                if count > MAX_NODES {
                    return Err(InputFailure::Code("structure_limit"));
                }
                stack.extend(entries.iter().map(|(_, value)| (value, depth + 1)));
            }
            PyVal::Float(number) if !number.is_finite() => return Err(InputFailure::Nonfinite),
            _ => {}
        }
    }
    Ok(parsed)
}

// The snapshot schema accepts no numeric fields. Preserve JSON types and
// emptiness so malformed numeric fields cannot turn into valid strings.
pub(super) fn snapshot_shape(value: &PyVal) -> Value {
    use guard_runtime_pyjson::escaped_code_points;
    let text = |encoded: &str| {
        escaped_code_points(encoded)
            .map(|code| char::from_u32(code).unwrap_or('\0'))
            .collect::<String>()
    };
    match value {
        PyVal::Null => Value::Null,
        PyVal::Bool(flag) => Value::Bool(*flag),
        PyVal::Int(_) | PyVal::Float(_) => 0.into(),
        PyVal::Str(value) => Value::String(text(value)),
        PyVal::List(items) => Value::Array(items.iter().map(snapshot_shape).collect()),
        PyVal::Dict(rows) => Value::Object(
            rows.iter()
                .map(|(key, value)| (text(key), snapshot_shape(value)))
                .collect(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authoring_structure_budget_does_not_mask_invalid_json() {
        let valid = |depth: usize| format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
        assert!(parse_exact_diagnostic(&valid(32)).is_ok());
        assert_eq!(
            parse_exact_diagnostic(&valid(33)),
            Err(InputFailure::Code("structure_limit")),
        );
        let malformed = format!("{}0,{}", "[".repeat(33), "]".repeat(33));
        assert_eq!(
            parse_exact_diagnostic(&malformed),
            Err(InputFailure::Code("invalid_json")),
        );
    }
}
