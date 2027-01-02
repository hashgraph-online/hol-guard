//! Exact CPython-compatible canonical contract bytes and passive effect claims.
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, PartialEq, Eq)]
struct ExactDecimal {
    sign: u8,
    coefficient: String,
    exponent: i64,
}
fn exact_decimal(raw: &str) -> Option<ExactDecimal> {
    let (sign, body) = raw.strip_prefix('-').map_or((0, raw), |s| (1, s));
    let (mantissa, exp) = body.split_once(['e', 'E']).unwrap_or((body, "0"));
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let exp = exp
        .parse::<i64>()
        .ok()?
        .checked_sub(fraction.len() as i64)?;
    let digits = format!("{whole}{fraction}");
    let nonzero = digits.trim_start_matches('0');
    if nonzero.is_empty() {
        return Some(ExactDecimal {
            sign: 0,
            coefficient: "0".into(),
            exponent: 0,
        });
    }
    let coefficient = nonzero.trim_end_matches('0');
    let exponent = exp.checked_add((nonzero.len() - coefficient.len()) as i64)?;
    Some(ExactDecimal {
        sign,
        coefficient: coefficient.into(),
        exponent,
    })
}
/// Python compares JSON number types before comparing their values.
/// _RoundedFraction is a separate float subclass; its equality still uses the
/// rounded floating point value, just as the historical _same_metadata does.
pub(super) fn same_number(a: &serde_json::Number, b: &serde_json::Number) -> bool {
    let a = a.to_string();
    let b = b.to_string();
    let integer = |raw: &str| !raw.contains(['.', 'e', 'E']);
    if integer(&a) && integer(&b) {
        return exact_decimal(&a) == exact_decimal(&b);
    }
    if integer(&a) || integer(&b) {
        return false;
    }
    let kind = |raw: &str| -> Option<(bool, f64)> {
        let rounded: f64 = raw.parse().ok()?;
        if !rounded.is_finite() {
            return None;
        }
        let exact = exact_decimal(raw)?;
        let repr = exact_decimal(&guard_runtime_pyjson::float_repr(rounded))?;
        Some((exact != repr, rounded))
    };
    kind(&a).zip(kind(&b)).is_some_and(|(a, b)| a == b)
}

type Correction = (usize, u8, String, i64);
enum Piece<'a> {
    Value(&'a Value),
    Key(&'a str),
    Delimiter(char),
}
fn children<'a>(value: &'a Value, stack: &mut Vec<Piece<'a>>, sort_keys: bool) -> Option<char> {
    match value {
        Value::Array(items) => {
            stack.push(Piece::Delimiter(']'));
            for (i, item) in items.iter().enumerate().rev() {
                stack.push(Piece::Value(item));
                if i > 0 {
                    stack.push(Piece::Delimiter(','));
                }
            }
            Some('[')
        }
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            if sort_keys {
                entries.sort_by(|(a, _), (b, _)| {
                    guard_runtime_pyjson::escaped_code_points(a)
                        .cmp(guard_runtime_pyjson::escaped_code_points(b))
                });
            }
            stack.push(Piece::Delimiter('}'));
            for (i, (key, item)) in entries.into_iter().enumerate().rev() {
                stack.push(Piece::Value(item));
                stack.push(Piece::Delimiter(':'));
                stack.push(Piece::Key(key));
                if i > 0 {
                    stack.push(Piece::Delimiter(','));
                }
            }
            Some('{')
        }
        _ => None,
    }
}

fn encode(
    value: &Value,
    out: &mut String,
    index: &mut usize,
    corrections: &mut Vec<Correction>,
) -> Option<()> {
    let mut stack = vec![Piece::Value(value)];
    while let Some(piece) = stack.pop() {
        match piece {
            Piece::Delimiter(c) => out.push(c),
            Piece::Key(key) => out.push_str(&super::pages::ascii_string(key)),
            Piece::Value(value) => {
                let position = *index;
                *index = index.checked_add(1)?;
                match value {
                    Value::Null => out.push_str("null"),
                    Value::Bool(v) => out.push_str(if *v { "true" } else { "false" }),
                    Value::Number(v) => {
                        let raw = v.to_string();
                        if raw.contains(['.', 'e', 'E']) {
                            let number: f64 = raw.parse().ok()?;
                            if !number.is_finite() {
                                return None;
                            }
                            let repr = guard_runtime_pyjson::float_repr(number);
                            let exact = exact_decimal(&raw)?;
                            if exact != exact_decimal(&repr)? {
                                corrections.push((
                                    position,
                                    exact.sign,
                                    exact.coefficient,
                                    exact.exponent,
                                ));
                            }
                            out.push_str(&repr);
                        } else {
                            out.push_str(if raw == "-0" { "0" } else { &raw });
                        }
                    }
                    Value::String(text) => out.push_str(&super::pages::ascii_string(text)),
                    _ => out.push(children(value, &mut stack, true)?),
                }
            }
        }
    }
    Some(())
}
pub fn contract_bytes(value: &Value) -> Option<Vec<u8>> {
    let mut text = String::new();
    let mut corrections = Vec::new();
    encode(value, &mut text, &mut 0, &mut corrections)?;
    if !corrections.is_empty() {
        text.push('\0');
        text.push_str(&serde_json::to_string(&corrections).ok()?);
    }
    Some(text.into_bytes())
}
pub fn declared_effect(annotations: &Value) -> &'static str {
    if !annotations.is_object() {
        return "unknown";
    }
    if annotations["destructiveHint"] == Value::Bool(true) {
        return "destructive";
    }
    if ["readOnlyHint", "destructiveHint"]
        .iter()
        .any(|k| annotations.get(k).is_some_and(|v| !v.is_boolean()))
    {
        return "unknown";
    }
    if annotations["readOnlyHint"] == Value::Bool(true) {
        return "readOnly";
    }
    if annotations["readOnlyHint"] == Value::Bool(false)
        && annotations["destructiveHint"] == Value::Bool(false)
    {
        return "write";
    }
    "unknown"
}
pub fn tool_inventory(tools: &[Value]) -> Option<(String, BTreeMap<String, usize>)> {
    let mut contracts = Vec::new();
    let mut counts = BTreeMap::new();
    for tool in tools {
        let map = tool.as_object()?;
        *counts
            .entry(declared_effect(&tool["annotations"]).to_owned())
            .or_insert(0) += 1;
        let contract = Value::Object(
            [
                "name",
                "description",
                "inputSchema",
                "outputSchema",
                "annotations",
                "execution",
            ]
            .into_iter()
            .filter_map(|k| map.get(k).map(|v| (k.to_owned(), v.clone())))
            .collect(),
        );
        contracts.push(Sha256::digest(contract_bytes(&contract)?));
    }
    contracts.sort_unstable();
    let mut hash = Sha256::new();
    hash.update(b"mcp-tools.v1\0");
    for contract in contracts {
        hash.update(contract);
    }
    Some((format!("{:x}", hash.finalize()), counts))
}
/// Reconstitute exact lexical numbers and Unicode codepoints for the host's
/// existing JSON-schema / YAML validators. This is local callback evidence.
pub fn callback_json(value: &Value) -> String {
    lexical_json(value, true)
}

/// Opaque state stays compact when transported inside the host's JSON request.
/// Preserve lone surrogate escapes, but emit ordinary Unicode only once.
pub(super) fn state_json(value: &Value) -> String {
    lexical_json(value, false)
}

fn lexical_string(value: &str, ascii: bool) -> String {
    if ascii {
        return super::pages::ascii_string(value);
    }
    use std::fmt::Write;
    let mut out = String::from("\"");
    for code in guard_runtime_pyjson::escaped_code_points(value) {
        match code {
            0x22 => out.push_str("\\\""),
            0x5c => out.push_str("\\\\"),
            8 => out.push_str("\\b"),
            9 => out.push_str("\\t"),
            10 => out.push_str("\\n"),
            12 => out.push_str("\\f"),
            13 => out.push_str("\\r"),
            _ => match char::from_u32(code) {
                Some(c) if code >= 32 => out.push(c),
                _ => write!(&mut out, "\\u{code:04x}").expect("string write"),
            },
        }
    }
    out.push('"');
    out
}

fn lexical_json(value: &Value, ascii: bool) -> String {
    let mut out = String::new();
    let mut stack = vec![Piece::Value(value)];
    while let Some(piece) = stack.pop() {
        match piece {
            Piece::Delimiter(c) => out.push(c),
            Piece::Key(key) => out.push_str(&lexical_string(key, ascii)),
            Piece::Value(value) => match value {
                Value::String(text) => out.push_str(&lexical_string(text, ascii)),
                Value::Array(_) | Value::Object(_) => {
                    out.push(children(value, &mut stack, false).expect("container"))
                }
                _ => out.push_str(&value.to_string()),
            },
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;
    #[test]
    fn compact_state_preserves_large_del_and_lossless_surrogate_values() {
        let value = serde_json::json!({"license":"\u{7f}".repeat(252 * 1024)});
        let compact = state_json(&value);
        assert!(compact.len() < 256 * 1024);
        assert_eq!(
            super::super::frames::parse_json_value(&compact),
            Some(value.clone())
        );
        assert!(callback_json(&value).contains(r"\u007f"));
        let worst_capture = "A".repeat((256usize * 1024).div_ceil(3) * 4);
        let request = serde_json::json!({"operation":"advance","state":{"page":{"skill":{"frontmatter":compact}}},"capture_base64":worst_capture});
        let mut host_wire = Vec::new();
        guard_contracts::write_canonical_json_with_limit(
            &request,
            &mut host_wire,
            2 * 1024 * 1024,
            "oversized",
        )
        .unwrap();
        let mixed = super::super::frames::parse_json_value(
            r#"{"key":"a\uD800\uF000\u007f\u0000\u0022\\雪🙂","number":0.1000000000000000001}"#,
        )
        .unwrap();
        assert_eq!(
            super::super::frames::parse_json_value(&state_json(&mixed)),
            Some(mixed)
        );
    }
    #[test]
    fn exact_historical_contract_bytes() {
        let rows: Vec<Value> = crate::scanner_mcp_discovery::test_oracle(include_bytes!(
            "../../hol-mcp-contract-oracle.json.gz"
        ));
        let mut count = 0;
        for row in rows {
            let raw = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}}",
                row["raw"].as_str().unwrap()
            );
            let messages = super::super::parse_frames(raw.as_bytes(), false, false).unwrap();
            let bytes = contract_bytes(&messages[0]["result"]).unwrap();
            let mut actual = String::new();
            for b in &bytes {
                write!(&mut actual, "{b:02x}").unwrap();
            }
            assert_eq!(actual, row["bytes"], "{row}");
            assert_eq!(format!("{:x}", Sha256::digest(bytes)), row["sha256"]);
            count += 1;
        }
        assert_eq!(count, 68);
    }
}
