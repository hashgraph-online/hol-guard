//! Decode the original Codex input and bind it to the stored approval.

use guard_command::hook_adapter_value::{OMap, OValue};
use guard_contracts::CodexLivePrecheckAdapterQueryV1;
use serde_json::{json, Value};

use super::{codex_live_precheck_for, Failure};
use crate::pyjson::{
    float_repr, parse_marking_lone_surrogates, JsonFailure, PyVal, LONE_SURROGATE_MARK,
};

/// Leave room in the resident response for the envelope around the payload.
const MAX_INPUT_DEPTH: usize = 96;
const INPUT_UNREPRESENTABLE: &str = "native_hook_adapter_raw_input_unrepresentable";

pub(super) fn precheck(
    query: &CodexLivePrecheckAdapterQueryV1,
    input: &str,
) -> Result<Value, Failure> {
    let parsed = match parse_marking_lone_surrogates(input) {
        Ok(payload @ PyVal::Dict(_)) => payload,
        Ok(_) | Err(JsonFailure::Syntax) => return Ok(json!({"hook_payload": null})),
        Err(_) => return Err(Failure::code(INPUT_UNREPRESENTABLE)),
    };
    let Some(OValue::Map(payload)) = ordered(parsed, MAX_INPUT_DEPTH) else {
        return Err(Failure::code(INPUT_UNREPRESENTABLE));
    };
    let precheck = codex_live_precheck_for(query, &payload)?;
    let hook_payload = if precheck["review_required"] == true {
        OValue::Map(payload).to_wire()
    } else {
        Value::Null
    };
    Ok(json!({"precheck": precheck, "hook_payload": hook_payload}))
}

fn ordered(value: PyVal, depth: usize) -> Option<OValue> {
    let child_depth = depth.checked_sub(1)?;
    Some(match value {
        PyVal::Null => OValue::Null,
        PyVal::Bool(value) => OValue::Bool(value),
        PyVal::Int(value) => OValue::Int(value),
        PyVal::Float(value) if value.is_finite() => OValue::Float(float_repr(value)),
        PyVal::Str(value) if !value.contains(LONE_SURROGATE_MARK) => OValue::Str(value),
        PyVal::List(items) => OValue::List(
            items
                .into_iter()
                .map(|item| ordered(item, child_depth))
                .collect::<Option<_>>()?,
        ),
        PyVal::Dict(entries) => OValue::Map(OMap::from_unique_entries(
            entries
                .into_iter()
                .map(|(key, item)| {
                    if key.contains(LONE_SURROGATE_MARK) {
                        return None;
                    }
                    Some((key, ordered(item, child_depth)?))
                })
                .collect::<Option<_>>()?,
        )),
        PyVal::Float(_) | PyVal::Str(_) => return None,
    })
}
