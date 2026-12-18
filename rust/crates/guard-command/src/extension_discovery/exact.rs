//! Exact typed source evidence never uses the metaschema projection.
use guard_contracts::python_float_repr;
use guard_runtime_pyjson::{escaped_code_points, PyVal};
use sha2::{Digest, Sha256};
use std::fmt::Write;

fn string(value: &str, out: &mut String) {
    out.push('"');
    for code in escaped_code_points(value) {
        match code {
            0x22 => out.push_str("\\\""),
            0x5c => out.push_str("\\\\"),
            0x08 => out.push_str("\\b"),
            0x09 => out.push_str("\\t"),
            0x0a => out.push_str("\\n"),
            0x0c => out.push_str("\\f"),
            0x0d => out.push_str("\\r"),
            0x20..=0x7e => out.push(char::from_u32(code).expect("ASCII")),
            0..=0xffff => write!(out, "\\u{code:04x}").expect("String sink"),
            _ => {
                let scalar = char::from_u32(code).expect("parsed scalar");
                for word in scalar.encode_utf16(&mut [0; 2]) {
                    write!(out, "\\u{word:04x}").expect("String sink");
                }
            }
        }
    }
    out.push('"');
}

fn indent(out: &mut String, depth: usize) {
    out.extend(std::iter::repeat_n(' ', 2 * depth));
}

fn write(value: &PyVal, out: &mut String, depth: usize) -> Result<(), &'static str> {
    if depth > 40 {
        return Err("structure_limit");
    }
    match value {
        PyVal::Null => out.push_str("null"),
        PyVal::Bool(v) => out.push_str(if *v { "true" } else { "false" }),
        PyVal::Int(v) => out.push_str(v),
        PyVal::Float(v) if v.is_finite() => out.push_str(&python_float_repr(*v)),
        PyVal::Float(_) => return Err("invalid_json"),
        PyVal::Str(v) => string(v, out),
        PyVal::List(v) if v.is_empty() => out.push_str("[]"),
        PyVal::Dict(v) if v.is_empty() => out.push_str("{}"),
        PyVal::List(v) => {
            out.push_str("[\n");
            for (i, item) in v.iter().enumerate() {
                indent(out, depth + 1);
                write(item, out, depth + 1)?;
                out.push_str(if i + 1 == v.len() { "\n" } else { ",\n" });
            }
            indent(out, depth);
            out.push(']');
        }
        PyVal::Dict(v) => {
            let mut v: Vec<_> = v.iter().collect();
            v.sort_unstable_by(|a, b| escaped_code_points(&a.0).cmp(escaped_code_points(&b.0)));
            out.push_str("{\n");
            for (i, (key, item)) in v.iter().enumerate() {
                indent(out, depth + 1);
                string(key, out);
                out.push_str(": ");
                write(item, out, depth + 1)?;
                out.push_str(if i + 1 == v.len() { "\n" } else { ",\n" });
            }
            indent(out, depth);
            out.push('}');
        }
    }
    Ok(())
}

pub(crate) fn digest(value: &PyVal) -> Result<[u8; 32], &'static str> {
    let mut out = String::new();
    write(value, &mut out, 0)?;
    out.push('\n');
    Ok(Sha256::digest(out).into())
}

#[derive(Clone, Copy)]
pub(crate) struct Record<'a>(&'a [(String, PyVal)]);

impl<'a> Record<'a> {
    pub(crate) fn from_value(value: &'a PyVal) -> Result<Self, &'static str> {
        value.as_dict().map(Self).ok_or("input_shape")
    }
    pub(crate) fn get(&self, name: &str) -> Option<&'a PyVal> {
        self.0
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    }
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
    pub(crate) fn keys(&self) -> impl Iterator<Item = &'a String> {
        self.0.iter().map(|(key, _)| key)
    }
}
impl<'a> std::ops::Index<&str> for Record<'a> {
    type Output = PyVal;
    fn index(&self, name: &str) -> &Self::Output {
        self.get(name).unwrap_or(&PyVal::Null)
    }
}
pub(crate) fn at<'a>(value: &'a PyVal, key: &str) -> &'a PyVal {
    value.get(key).unwrap_or(&PyVal::Null)
}
pub(crate) fn bool_value(value: &PyVal) -> Option<bool> {
    match value {
        PyVal::Bool(flag) => Some(*flag),
        _ => None,
    }
}
pub(crate) fn object(fields: impl IntoIterator<Item = (&'static str, PyVal)>) -> PyVal {
    PyVal::Dict(
        fields
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect(),
    )
}
pub(crate) fn strings(values: &[String]) -> PyVal {
    PyVal::List(values.iter().cloned().map(PyVal::Str).collect())
}
