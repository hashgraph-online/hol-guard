//! Exact typed source evidence never uses the metaschema projection.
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

/// CPython chooses the even decimal on equal-distance shortest ties. The
/// pinned serde_json finite-f64 writer supplies those digits; Rust's Display
/// and lower-exponential formatters choose other digits on some ties.
fn discovery_float_repr(value: f64) -> String {
    let sign = if value.is_sign_negative() { "-" } else { "" };
    if value == 0.0 {
        return format!("{sign}0.0");
    }

    let shortest = serde_json::to_string(&value.abs()).expect("finite f64 serializes");
    let (coefficient, exponent) = shortest
        .split_once('e')
        .map_or((shortest.as_str(), 0), |(coefficient, exponent)| {
            (coefficient, exponent.parse::<i32>().expect("f64 exponent"))
        });
    let raw: String = coefficient.chars().filter(|c| *c != '.').collect();
    let significant = raw.trim_start_matches('0');
    let digits = significant.trim_end_matches('0');
    let point = coefficient.find('.').unwrap_or(coefficient.len()) as i32 + exponent
        - (raw.len() - significant.len()) as i32;

    if point <= -4 || point > 16 {
        let mantissa = if digits.len() == 1 {
            digits.to_owned()
        } else {
            format!("{}.{}", &digits[..1], &digits[1..])
        };
        let exponent = point - 1;
        let exponent_sign = if exponent < 0 { "-" } else { "+" };
        format!("{sign}{mantissa}e{exponent_sign}{:02}", exponent.abs())
    } else if point <= 0 {
        format!("{sign}0.{}{}", "0".repeat((-point) as usize), digits)
    } else if point as usize >= digits.len() {
        format!(
            "{sign}{digits}{}.0",
            "0".repeat(point as usize - digits.len())
        )
    } else {
        let point = point as usize;
        format!("{sign}{}.{}", &digits[..point], &digits[point..])
    }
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
        PyVal::Float(v) if v.is_finite() => out.push_str(&discovery_float_repr(*v)),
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

#[cfg(test)]
mod float_tests {
    use super::discovery_float_repr;

    #[test]
    fn exact_python_shortest_float_ties_and_notation() {
        for (value, expected) in [
            (1_000_000_000_000_000.0 + 0.25, "1000000000000000.2"),
            (-(1_000_000_000_000_000.0 + 0.25), "-1000000000000000.2"),
            (1.25, "1.25"),
            (-0.0, "-0.0"),
            (f64::from_bits(1), "5e-324"),
            (1e-5, "1e-05"),
            (1e-4, "0.0001"),
            (1e15, "1000000000000000.0"),
            (1e16, "1e+16"),
        ] {
            assert_eq!(discovery_float_repr(value), expected);
        }
    }
}
