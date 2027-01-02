use super::*;
/// Skill-loader values differ from Hermes: merge keys are refused, ordinary
/// duplicate keys use PyYAML's last-value, first-position rule.
pub(crate) fn construct_skill(node: &Node) -> Built<Value> {
    if matches!(node, Node::RecursiveAlias) {
        return Ok(Ok(Value::Foreign(Foreign::Pairs)));
    }
    let tag = resolved_tag(node);
    match (node, tag.as_str()) {
        (Node::Map { pairs, .. }, "tag:yaml.org,2002:map") => {
            let mut out: Vec<(Value, Value)> = Vec::new();
            let mut keys = Vec::new();
            for (key, value) in pairs {
                if resolved_tag(key) == TAG_MERGE {
                    return fail(Failure::Parse);
                }
                let key = if resolved_tag(key) == TAG_VALUE {
                    Value::Str("=".into())
                } else {
                    step!(construct_skill(key))
                };
                let Some(identity) = hashable(&key) else {
                    return fail(Failure::Invalid);
                };
                let value = step!(construct_skill(value));
                if let Some(i) = keys.iter().position(|v| *v == identity) {
                    out[i].1 = value;
                } else {
                    keys.push(identity);
                    out.push((key, value));
                }
            }
            Ok(Ok(Value::Dict(out)))
        }
        (Node::Seq { items, .. }, "tag:yaml.org,2002:seq") => {
            let mut out = Vec::new();
            for item in items {
                out.push(step!(construct_skill(item)))
            }
            Ok(Ok(Value::List(out)))
        }
        (Node::Map { pairs, .. }, "tag:yaml.org,2002:set") => {
            for (key, value) in pairs {
                if resolved_tag(key) == TAG_MERGE {
                    return fail(Failure::Parse);
                }
                let key = if resolved_tag(key) == TAG_VALUE {
                    Value::Str("=".into())
                } else {
                    step!(construct_skill(key))
                };
                if hashable(&key).is_none() {
                    return fail(Failure::Parse);
                }
                step!(construct_skill(value));
            }
            Ok(Ok(Value::Foreign(Foreign::Set)))
        }
        (Node::Seq { items, .. }, "tag:yaml.org,2002:omap" | "tag:yaml.org,2002:pairs") => {
            for item in items {
                let Node::Map { pairs, .. } = item else {
                    return fail(Failure::Parse);
                };
                let [(key, value)] = pairs.as_slice() else {
                    return fail(Failure::Parse);
                };
                step!(construct_skill(key));
                step!(construct_skill(value));
            }
            if items.is_empty() {
                Ok(Ok(Value::List(Vec::new())))
            } else {
                Ok(Ok(Value::Foreign(Foreign::Pairs)))
            }
        }
        _ => construct(node),
    }
}
const TYPED_KEY: &str = "__hol_skill_typed_v1";

#[path = "hermes_yaml_skill_values.rs"]
mod typed;

pub(crate) fn skill_pyval(v: Value, selected: &[&str]) -> Built<PyVal> {
    let Value::Dict(fields) = v else {
        return Ok(Ok(PyVal::Null));
    };
    let mut projected = Vec::new();
    let mut typed_fields = Vec::new();
    for (key, val) in fields {
        let Value::Str(key) = key else {
            continue;
        };
        if selected.contains(&key.as_str()) {
            if matches!(key.as_str(), "name" | "description" | "license")
                && !matches!(val, Value::Str(_))
            {
                continue;
            }
            match skill_value(&val) {
                Ok(Ok(v)) => projected.push((key, v)),
                Ok(Err(error)) => return fail(error),
                Err(_) => typed_fields.push((key, step!(typed::encode(&val)))),
            }
        }
    }
    if !typed_fields.is_empty() {
        projected.push((TYPED_KEY.into(), PyVal::Dict(typed_fields)));
    }
    Ok(Ok(PyVal::Dict(projected)))
}
fn skill_value(v: &Value) -> Built<PyVal> {
    let p = match v {
        Value::Null => PyVal::Null,
        Value::Bool(b) => PyVal::Bool(*b),
        Value::Int(s) => PyVal::Int(s.clone()),
        Value::Float(f) => PyVal::Float(*f),
        Value::Str(s) => PyVal::Str(s.clone()),
        Value::List(a) => {
            let mut values = Vec::new();
            for v in a {
                values.push(step!(skill_value(v)))
            }
            PyVal::List(values)
        }
        Value::Dict(a) => {
            let mut values = Vec::new();
            for (k, v) in a {
                let Value::Str(k) = k else {
                    return Err(ERR_UNREPRESENTABLE);
                };
                values.push((k.clone(), step!(skill_value(v))))
            }
            PyVal::Dict(values)
        }
        Value::Foreign(_) => return Err(ERR_UNREPRESENTABLE),
    };
    Ok(Ok(p))
}
