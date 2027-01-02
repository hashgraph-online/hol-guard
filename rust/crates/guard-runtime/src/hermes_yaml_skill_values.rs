//! Typed wire representation for YAML values with no faithful JSON scalar or
//! object-key representation. Only the native skill constructor can emit
//! this side channel; ordinary JSON manifests never invoke it.
use super::{Built, Foreign, PyVal, Value, ERR_UNREPRESENTABLE};
use crate::pyjson::escaped_code_points;

fn tagged(tag: &str, value: PyVal) -> PyVal {
    PyVal::List(vec![PyVal::Str(tag.into()), value])
}

fn codes(text: &str) -> PyVal {
    PyVal::List(
        escaped_code_points(text)
            .map(|cp| PyVal::Int(cp.to_string()))
            .collect(),
    )
}

pub(super) fn encode(value: &Value) -> Built<PyVal> {
    let result = match value {
        Value::Null => tagged("null", PyVal::Null),
        Value::Bool(v) => tagged("bool", PyVal::Bool(*v)),
        Value::Int(v) => tagged("int", PyVal::Int(v.clone())),
        Value::Float(v) => tagged("float", PyVal::Float(*v)),
        Value::Str(v) => tagged("str", codes(v)),
        Value::List(rows) => {
            let mut items = Vec::new();
            for item in rows {
                items.push(super::step!(encode(item)));
            }
            tagged("list", PyVal::List(items))
        }
        Value::Dict(rows) => {
            let mut items = Vec::new();
            for (key, val) in rows {
                items.push(PyVal::List(vec![
                    super::step!(encode(key)),
                    super::step!(encode(val)),
                ]));
            }
            tagged("dict", PyVal::List(items))
        }
        Value::Foreign(Foreign::Timestamp(v)) => tagged("timestamp", PyVal::Str(v.clone())),
        Value::Foreign(Foreign::Bytes(v)) => tagged(
            "bytes",
            PyVal::List(v.iter().map(|byte| PyVal::Int(byte.to_string())).collect()),
        ),
        // These were refused before the typed receipt and remain refused.
        // The current YAML constructor does not retain their full identity.
        Value::Foreign(Foreign::Set | Foreign::Pairs) => return Err(ERR_UNREPRESENTABLE),
    };
    Ok(Ok(result))
}
