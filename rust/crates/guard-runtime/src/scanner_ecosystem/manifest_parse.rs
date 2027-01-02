use super::pyjson::{escaped_code_points, parse_escaping_lone_surrogates, PyVal};
use serde_json::{json, Value};
fn string(s: &str, out: &mut String) {
    out.push('"');
    for c in escaped_code_points(s) {
        match c {
            0x22 => out.push_str("\\\""),
            0x5c => out.push_str("\\\\"),
            0..=0x1f | 0xd800..=0xdfff => out.push_str(&format!("\\u{c:04x}")),
            _ => out.push(char::from_u32(c).expect("valid escaped scalar")),
        }
    }
    out.push('"');
}
pub(crate) fn serialize(v: &PyVal, out: &mut String) {
    match v {
        PyVal::Null => out.push_str("null"),
        PyVal::Bool(v) => out.push_str(if *v { "true" } else { "false" }),
        PyVal::Int(v) => out.push_str(v),
        PyVal::Float(v) => out.push_str(&if v.is_nan() {
            "NaN".into()
        } else if *v == f64::INFINITY {
            "Infinity".into()
        } else if *v == f64::NEG_INFINITY {
            "-Infinity".into()
        } else {
            super::pyjson::float_repr(*v)
        }),
        PyVal::Str(v) => string(v, out),
        PyVal::List(v) => {
            out.push('[');
            for (i, x) in v.iter().enumerate() {
                if i > 0 {
                    out.push(',')
                }
                serialize(x, out)
            }
            out.push(']')
        }
        PyVal::Dict(v) => {
            out.push('{');
            for (i, (k, x)) in v.iter().enumerate() {
                if i > 0 {
                    out.push(',')
                }
                string(k, out);
                out.push(':');
                serialize(x, out)
            }
            out.push('}')
        }
    }
}
fn strip(s: &str) -> String {
    let v = s.as_bytes();
    let mut i = 0;
    let mut out = Vec::with_capacity(v.len());
    let mut quote = false;
    let mut escape = false;
    while i < v.len() {
        let b = v[i];
        if quote {
            out.push(b);
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                quote = false;
            }
        } else if b == b'"' {
            quote = true;
            out.push(b);
        } else if b == b'/' && v.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < v.len() && v[i] != b'\n' {
                i += 1
            }
            continue;
        } else if b == b'/' && v.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < v.len() {
                if v[i] == b'*' && v.get(i + 1) == Some(&b'/') {
                    i += 2;
                    break;
                }
                if v[i] == b'\n' {
                    out.push(b'\n')
                }
                i += 1;
            }
            continue;
        } else {
            out.push(b)
        }
        i += 1;
    }
    String::from_utf8(out).expect("comment removes complete byte ranges")
}
fn parse(s: &str) -> Result<PyVal, &'static str> {
    let value = parse_escaping_lone_surrogates(s).map_err(|_| "invalid-json")?;
    if !matches!(value, PyVal::Dict(_)) {
        return Err("not-object");
    }
    Ok(value)
}
pub fn probe(d: &Value) -> Value {
    let Some(s) = d["source"].as_str() else {
        return json!(null);
    };
    let jsonc = d["jsonc"] == true;
    let has_comments = s.contains("//") || s.contains("/*");
    let result = if jsonc && has_comments {
        parse(&strip(s))
    } else {
        parse(s)
    };
    let result = match result {
        Err(first) if !jsonc && has_comments => {
            let changed = strip(s);
            if changed != s {
                parse(&changed)
            } else {
                Err(first)
            }
        }
        other => other,
    };
    match result {
        Ok(v) => {
            let mut raw = String::new();
            serialize(&v, &mut raw);
            json!({"raw":raw,"error":null})
        }
        Err(reason) => json!({"raw":"{}","error":reason}),
    }
}
pub fn read_and_parse(d: &Value) -> Value {
    read_and_parse_with(d, super::secure_io::read)
}
fn read_and_parse_with(
    d: &Value,
    read: impl FnOnce(&std::path::Path, &std::path::Path, usize) -> std::io::Result<Vec<u8>>,
) -> Value {
    let (Some(root), Some(path), Some(limit)) = (
        d["root"].as_str(),
        d["candidate"].as_str(),
        d["limit"].as_u64(),
    ) else {
        return json!(null);
    };
    let Ok(limit) = usize::try_from(limit) else {
        return json!(null);
    };
    let (Some(root), Some(path)) = (
        super::path_codec::decode(root),
        super::path_codec::decode(path),
    ) else {
        return json!({"raw":"{}","error":"read-error"});
    };
    let bytes = match read(
        std::path::Path::new(&root),
        std::path::Path::new(&path),
        limit,
    ) {
        Ok(v) => v,
        Err(e) => {
            return json!({"raw":"{}","error":match e.kind(){std::io::ErrorKind::NotFound=>"file-not-found",std::io::ErrorKind::PermissionDenied=>"permission-denied",_=>"read-error"}})
        }
    };
    let Ok(source) = String::from_utf8(bytes) else {
        return json!({"raw":"{}","error":"read-error"});
    };
    // Python Path.read_text normalizes CRLF and bare CR.
    probe(&json!({"source":source.replace("\r\n","\n").replace('\r',"\n"),"jsonc":d["jsonc"]}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn permission_error_survives_native_opencode_projection() {
        let response = read_and_parse_with(
            &json!({"root":"fixture","candidate":"fixture/opencode.json","limit":1024}),
            |_, _, _| Err(std::io::ErrorKind::PermissionDenied.into()),
        );
        assert_eq!(response["error"], "permission-denied");
        let result = super::super::opencode::parse(
            &json!({"layers":[{"path":"opencode.json","manifest":{},"error":response["error"]}],"manifest_path":"opencode.json"}),
        );
        assert_eq!(result["manifest_parse_error"], true);
        assert_eq!(result["manifest_parse_error_reason"], "permission-denied");
    }
}
