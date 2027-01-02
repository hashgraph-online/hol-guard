use super::*;
/// Skill-loader values differ from Hermes: merge keys are refused, ordinary
/// duplicate keys use PyYAML's last-value, first-position rule.
pub(crate) fn construct_skill(node: &Node) -> Built<Value> {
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
        _ => construct(node),
    }
}
pub(crate) fn skill_pyval(v: Value) -> Built<PyVal> {
    let p = match v {
        Value::Null => PyVal::Null,
        Value::Bool(b) => PyVal::Bool(b),
        Value::Int(s) => PyVal::Int(s),
        Value::Float(f) => PyVal::Float(f),
        Value::Str(s) => PyVal::Str(s),
        Value::List(a) => {
            let mut values = Vec::new();
            for v in a {
                values.push(step!(skill_pyval(v)))
            }
            PyVal::List(values)
        }
        Value::Dict(a) => {
            let mut values = Vec::new();
            for (k, v) in a {
                let Value::Str(k) = k else {
                    return Err(ERR_UNREPRESENTABLE);
                };
                values.push((k, step!(skill_pyval(v))))
            }
            PyVal::Dict(values)
        }
        Value::Foreign(_) => return Err(ERR_UNREPRESENTABLE),
    };
    Ok(Ok(p))
}
