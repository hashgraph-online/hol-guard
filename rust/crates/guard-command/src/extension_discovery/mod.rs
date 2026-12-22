//! Build normalized offline extension discovery snapshots.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt::Write;
pub mod cli_formats;
mod exact;
pub mod metadata;
pub mod replay;
pub mod strict_input;

#[derive(Clone, Debug)]
pub enum Evidence {
    FixtureJson(Value),
    ExactSha256([u8; 32]),
}
impl From<Value> for Evidence {
    fn from(value: Value) -> Self {
        Self::FixtureJson(value)
    }
}
impl Evidence {
    fn digest(&self) -> Result<String, &'static str> {
        match self {
            Self::FixtureJson(value) => digest(value),
            Self::ExactSha256(bytes) => Ok(format!(
                "{:x}",
                sha2::digest::Output::<Sha256>::from(*bytes)
            )),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Operation {
    pub path: Vec<String>,
    pub name: String,
    pub flags: Vec<String>,
    pub options: Vec<String>,
    pub evidence: Evidence,
    pub hints: Vec<String>,
}

#[derive(Debug)]
pub struct Fixture {
    pub metadata: Value,
    pub adapter: String,
    pub source_sha256: String,
    pub operations: Vec<Operation>,
    pub limitations: Vec<String>,
}

fn write_scalar(text: &str, output: &mut String) {
    for c in text.chars() {
        if c < '\u{007f}' {
            output.push(c);
        } else {
            for w in c.encode_utf16(&mut [0; 2]) {
                write!(output, "\\u{w:04x}").expect("formatting into a string succeeds");
            }
        }
    }
}

fn write_pretty(value: &Value, output: &mut String, depth: usize) -> Result<(), &'static str> {
    if depth > 40 {
        return Err("structure_limit");
    }
    let pad = |output: &mut String, level| {
        output.extend(std::iter::repeat_n(' ', 2 * level));
    };
    match value {
        Value::Object(object) if !object.is_empty() => {
            output.push_str("{\n");
            let mut keys: Vec<_> = object.keys().collect();
            keys.sort();
            for (i, key) in keys.iter().enumerate() {
                pad(output, depth + 1);
                let serialized = serde_json::to_string(key).map_err(|_| "snapshot_encoding")?;
                write_scalar(&serialized, output);
                output.push_str(": ");
                write_pretty(&object[*key], output, depth + 1)?;
                if i + 1 != keys.len() {
                    output.push(',');
                }
                output.push('\n');
            }
            pad(output, depth);
            output.push('}');
        }
        Value::Array(array) if !array.is_empty() => {
            output.push_str("[\n");
            for (i, item) in array.iter().enumerate() {
                pad(output, depth + 1);
                write_pretty(item, output, depth + 1)?;
                if i + 1 != array.len() {
                    output.push(',');
                }
                output.push('\n');
            }
            pad(output, depth);
            output.push(']');
        }
        Value::Number(number) if number.to_string().contains(['.', 'e', 'E']) => {
            let f = number
                .as_f64()
                .filter(|f| f.is_finite())
                .ok_or("invalid_json")?;
            output.push_str(&guard_contracts::python_float_repr(f));
        }
        value => {
            let serialized = serde_json::to_string(value).map_err(|_| "snapshot_encoding")?;
            write_scalar(&serialized, output);
        }
    }
    Ok(())
}

pub fn canonical_json(value: &Value) -> Result<String, &'static str> {
    let mut output = String::new();
    write_pretty(value, &mut output, 0)?;
    output.push('\n');
    Ok(output)
}

fn digest(value: &Value) -> Result<String, &'static str> {
    Ok(format!("{:x}", Sha256::digest(canonical_json(value)?)))
}

fn grammar(value: &str, maximum: usize, punctuation: &[u8]) -> bool {
    value.len() <= maximum
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || punctuation.contains(&b))
}

fn option(value: &str) -> bool {
    let Some(token) = value.strip_prefix("--").or_else(|| value.strip_prefix('-')) else {
        return false;
    };
    value.len() <= 64 && grammar(token, 63, b"_-")
}

fn normalized_name(value: &str) -> String {
    value
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

fn sorted_unique(values: Vec<String>) -> BTreeSet<String> {
    values.into_iter().collect()
}

fn operation(op: Operation, mcp: bool) -> Result<Value, &'static str> {
    if op.path.len() > 8 || op.flags.len() + op.options.len() > 128 {
        return Err("operation_limit");
    }
    if !op.path.iter().all(|p| grammar(p, 64, b"_.:+-"))
        || !op.flags.iter().chain(op.options.iter()).all(|f| option(f))
    {
        return Err("invalid_identifier");
    }
    let flags = sorted_unique(op.flags);
    let options = sorted_unique(op.options);
    if !flags.is_disjoint(&options) {
        return Err("option_arity");
    }
    if mcp {
        if !grammar(&op.name, 128, b"_.-") {
            return Err("invalid_identifier");
        }
        if normalized_name(&op.name) == "other"
            || !op.path.is_empty()
            || !flags.is_empty()
            || !options.is_empty()
        {
            return Err("mcp_identity");
        }
    } else if !op.name.is_empty() {
        return Err("cli_identity");
    }
    let kind = if mcp { "mcp" } else { "cli" };
    let prefix = if mcp { "tool" } else { "op" };
    let id = digest(&json!({"kind":kind, "path":op.path, "name":op.name}))?;
    Ok(json!({
        "id":format!("{prefix}-{}", &id[..16]),
        "path":op.path,
        "name":op.name,
        "flags":flags,
        "optionsWithValues":options,
        "evidenceSha256":op.evidence.digest()?,
        "hints":sorted_unique(op.hints),
    }))
}

fn operation_key(op: &Value) -> (Vec<String>, String) {
    let path = op["path"]
        .as_array()
        .expect("owned path")
        .iter()
        .map(|v| v.as_str().expect("owned token").to_owned())
        .collect();
    let name = op["name"].as_str().expect("owned name").to_owned();
    (path, name)
}

pub fn snapshot(input: Fixture) -> Result<Value, &'static str> {
    let kind = input.metadata["kind"].as_str().ok_or("invalid_metadata")?;
    if !matches!(kind, "cli" | "mcp") {
        return Err("invalid_metadata");
    }
    let mcp = kind == "mcp";
    let max = if mcp { 79 } else { 256 };
    if input.operations.is_empty() || input.operations.len() > max {
        return Err("operation_limit");
    }
    if !matches!(
        input.adapter.as_str(),
        "cli" | "help" | "click" | "oclif" | "mcp"
    ) || mcp != (input.adapter == "mcp")
    {
        return Err("adapter_kind");
    }
    if input.source_sha256.len() != 64
        || !input
            .source_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("snapshot_digest");
    }
    let mut identities = BTreeSet::new();
    let mut identifiers = BTreeSet::new();
    let mut ops = input
        .operations
        .into_iter()
        .map(|op| operation(op, mcp))
        .collect::<Result<Vec<_>, _>>()?;
    for row in &ops {
        let (path, name) = operation_key(row);
        let identity = if mcp {
            vec![normalized_name(&name)]
        } else {
            path.iter().map(|v| v.to_ascii_lowercase()).collect()
        };
        if !identities.insert(identity) || !identifiers.insert(row["id"].as_str()) {
            return Err("duplicate_operation");
        }
    }
    ops.sort_by_cached_key(operation_key);
    let mut snapshot = json!({
        "schemaVersion":"guard.extension-discovery.v1",
        "metadata":input.metadata,
        "adapter":input.adapter,
        "sourceSha256":input.source_sha256,
        "operations":ops,
        "limitations":sorted_unique(input.limitations),
    });
    snapshot["digest"] = json!(digest(&snapshot)?);
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(ops: Vec<Operation>) -> Fixture {
        Fixture {
            metadata: json!({"kind":"cli","name":"Fixture"}),
            adapter: "cli".into(),
            source_sha256: "a".repeat(64),
            operations: ops,
            limitations: vec!["metadata-is-not-semantics".into()],
        }
    }

    fn leaf(name: &str) -> Operation {
        Operation {
            name: String::new(),
            path: vec![name.to_owned()],
            flags: vec!["--quiet".into()],
            options: vec!["--format".into()],
            evidence: json!({"label":"Café"}).into(),
            hints: vec![],
        }
    }

    #[test]
    fn normalizes_ordinary_inventory_order_and_rejects_duplicates() {
        let fixture = project(vec![leaf("show"), leaf("list")]);
        let result = snapshot(fixture).unwrap();
        assert_eq!(result["operations"][0]["path"][0], "list");
        assert_eq!(
            snapshot(project(vec![leaf("show"), leaf("SHOW")])),
            Err("duplicate_operation")
        );
        assert_eq!(snapshot(project(vec![])), Err("operation_limit"));
    }

    #[test]
    fn preserves_legacy_ascii_escaping() {
        assert_eq!(
            canonical_json(&json!({"title":"Café 📝"})).unwrap(),
            "{\n  \"title\": \"Caf\\u00e9 \\ud83d\\udcdd\"\n}\n"
        );
    }
}

mod authoring_homepage;

pub mod discovery_diagnostics;
pub mod native_wire;
