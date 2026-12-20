use serde_json::Value;

/// `json.dumps(payload, indent=2, sort_keys=True)` — recursively sort object
/// keys, indent 2, `": "`/`,` separators, `ensure_ascii=False` is the Python
/// default ONLY when `ensure_ascii` omitted? No: Python default is
/// `ensure_ascii=True` → non-ASCII escapes as `\uXXXX`. We match that.
pub(super) fn json_dumps_sorted_indent2(value: &Value) -> String {
    let mut out = String::new();
    dumps_sorted(value, 0, &mut out);
    out
}

fn dumps_sorted(value: &Value, depth: usize, out: &mut String) {
    const INDENT: &str = "  ";
    match value {
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            let pad: String = INDENT.repeat(depth + 1);
            let mut first = true;
            for k in keys {
                if !first {
                    out.push(',');
                }
                first = false;
                out.push('\n');
                out.push_str(&pad);
                out.push_str(&dumps_string(k));
                out.push_str(": ");
                dumps_sorted(&map[k], depth + 1, out);
            }
            out.push('\n');
            out.push_str(&INDENT.repeat(depth));
            out.push('}');
        }
        Value::Array(arr) => {
            if arr.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            let pad: String = INDENT.repeat(depth + 1);
            let mut first = true;
            for item in arr {
                if !first {
                    out.push(',');
                }
                first = false;
                out.push('\n');
                out.push_str(&pad);
                dumps_sorted(item, depth + 1, out);
            }
            out.push('\n');
            out.push_str(&INDENT.repeat(depth));
            out.push(']');
        }
        Value::String(s) => out.push_str(&dumps_string(s)),
        _ => {
            // numbers/bools/null: serde_json's compact formatting matches
            // Python's `json.dumps` scalar rendering for these types.
            out.push_str(&serde_json::to_string(value).unwrap_or_else(|_| "null".into()));
        }
    }
}

/// Python `json.dumps` string escaping with `ensure_ascii=True`: escapes
/// `"` `\` control chars, and every non-ASCII char as `\uXXXX` (or a surrogate
/// pair for astral planes).
fn dumps_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if (c as u32) < 0x7f => out.push(c),
            c => {
                // ensure_ascii=True → BMP as \uXXXX, astral as surrogate pair.
                let cp = c as u32;
                if cp <= 0xFFFF {
                    out.push_str(&format!("\\u{cp:04x}"));
                } else {
                    let v = cp - 0x1_0000;
                    let hi = 0xD800 + (v >> 10);
                    let lo = 0xDC00 + (v & 0x3FF);
                    out.push_str(&format!("\\u{hi:04x}\\u{lo:04x}"));
                }
            }
        }
    }
    out.push('"');
    out
}
