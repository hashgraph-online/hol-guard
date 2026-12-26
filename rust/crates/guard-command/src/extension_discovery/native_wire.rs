//! Bounded offline authoring wire. No filesystem, network, executable input or launches.
use crate::extension_discovery::{
    cli_formats, discovery_diagnostics::Diagnostic, metadata, replay, snapshot, strict_input,
    Fixture,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const INPUT: usize = 1_048_576;
pub(crate) const MAX_WIRE_BYTES: usize = 4 * INPUT.div_ceil(3) + 16 * 1024;
const REQUEST: &str = "guard.extension-discovery-request.v1";
const ANSWER: &str = "guard.extension-discovery-answer.v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Request {
    schema_version: String,
    adapter: String,
    metadata: Value,
    separator: Value,
    raw_base64: String,
}

const BAD_ENCODING: Diagnostic = Diagnostic::new("input_encoding", "Input must be valid UTF-8.");
const BAD_BYTES: Diagnostic =
    Diagnostic::new("input_limit", "Input exceeds the documented byte limit.");
const BAD_WIRE: Diagnostic = Diagnostic::new(
    "discovery_native",
    "The verified native discovery helper did not return a usable response.",
);

fn input_error(error: strict_input::InputFailure) -> Diagnostic {
    let code = error.code();
    if let Some(message) = error.message() {
        return Diagnostic::new(code, message);
    }
    match code {
        "duplicate_json_key" => Diagnostic::new(code, "JSON input contains duplicate object keys."),
        "integer_limit" => {
            Diagnostic::new(code, "JSON integers exceed the documented 512-digit limit.")
        }
        "structure_limit" => {
            Diagnostic::new(code, "Input exceeds the documented structure budget.")
        }
        "input_limit" => BAD_BYTES,
        "parser_nesting_limit" => Diagnostic::new(code, ""),
        _ => BAD_WIRE,
    }
}

fn decode(request: &Request) -> Result<Vec<u8>, Diagnostic> {
    if request.raw_base64.len() > 4 * INPUT.div_ceil(3) {
        return Err(BAD_BYTES);
    }
    let bytes = STANDARD.decode(&request.raw_base64).map_err(|_| BAD_WIRE)?;
    if bytes.len() > INPUT {
        return Err(BAD_BYTES);
    }
    Ok(bytes)
}

fn apply(mut request: Request) -> Result<Value, Diagnostic> {
    let adapter = request.adapter.as_str();
    let separator = match &request.separator {
        Value::Null => None,
        Value::String(value) => Some(value.as_str()),
        _ => return Err(BAD_WIRE),
    };
    if adapter == "snapshot" {
        if !request.metadata.is_null() || separator.is_some() {
            return Err(Diagnostic::new(
                "snapshot_override",
                "Snapshot replay does not accept identity or adapter overrides.",
            ));
        }
    } else {
        // Python's Metadata.to_dict omits explicitly empty optional fields.
        if let Some(metadata) = request.metadata.as_object_mut() {
            for field in ["license", "description"] {
                if metadata.get(field).and_then(Value::as_str) == Some("") {
                    metadata.remove(field);
                }
            }
        }
        let kind = request.metadata["kind"].as_str();
        if request.metadata.is_null() {
            return Err(Diagnostic::new(
                "missing_metadata",
                "Source discovery requires explicit publisher and target metadata.",
            ));
        }
        metadata::validate(&request.metadata).map_err(|code| Diagnostic::metadata(code, kind))?;
        if separator.is_some() && adapter != "oclif" {
            return Err(Diagnostic::new(
                "adapter_option",
                "A topic separator applies only to oclif manifest input.",
            ));
        }
    }
    if !matches!(adapter, "snapshot" | "help" | "cli" | "click" | "oclif") {
        return Err(Diagnostic::new(
            "unknown_adapter",
            "Unsupported offline source adapter.",
        ));
    }
    let bytes = decode(&request)?;
    let raw = std::str::from_utf8(&bytes).map_err(|_| BAD_ENCODING)?;
    if adapter == "snapshot" {
        let exact = strict_input::parse_exact_diagnostic(raw).map_err(input_error)?;
        let shape = strict_input::snapshot_shape(&exact);
        return replay::replay_diagnostic(shape);
    }
    let parse = || strict_input::parse_exact_diagnostic(raw).map_err(input_error);
    let adapt = |error: cli_formats::AdapterError| Diagnostic::new(error.code(), error.message());
    let (operations, mut limitations) = match adapter {
        "help" => cli_formats::help(raw).map_err(adapt)?,
        "cli" => cli_formats::cli(&parse()?).map_err(adapt)?,
        "click" => cli_formats::click(&parse()?).map_err(adapt)?,
        "oclif" => cli_formats::oclif(
            &parse()?,
            separator.filter(|s| !s.is_empty()).unwrap_or("colon"),
        )
        .map_err(adapt)?,
        _ => return Err(BAD_WIRE),
    };
    limitations.push("metadata-is-not-semantics".into());
    if request.metadata["kind"] == "cli" {
        limitations.push("unknown-cli-operations-review".into());
    }
    let inventory_error = operations.is_empty()
        || operations.len()
            > if request.metadata["kind"] == "mcp" {
                79
            } else {
                256
            };
    let discovery = snapshot(Fixture {
        metadata: request.metadata,
        adapter: request.adapter,
        source_sha256: format!("{:x}", Sha256::digest(bytes)),
        operations,
        limitations,
    })
    .map_err(|code| {
        if inventory_error {
            Diagnostic::inventory(code)
        } else {
            Diagnostic::operation(code)
        }
    })?;
    replay::validate_snapshot_shape(&discovery)?;
    Ok(discovery)
}

pub(crate) fn evaluate(frame: &[u8]) -> Result<Value, &'static str> {
    if frame.len() > MAX_WIRE_BYTES {
        return Err("wire_limit");
    }
    let request: Request = serde_json::from_slice(frame).map_err(|_| "wire_shape")?;
    if request.schema_version != REQUEST {
        return Err("wire_schema");
    }
    match apply(request) {
        Ok(discovery) => Ok(json!({"schemaVersion":ANSWER,"discovery":discovery})),
        Err(error) if error.code == "parser_nesting_limit" => Ok(json!({
            "schemaVersion":ANSWER,
            "compatibility":"parser_nesting_diagnostic_v1"
        })),
        Err(error) => Ok(json!({
            "schemaVersion":ANSWER,
            "error":{"code":error.code,"message":error.message}
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(adapter: &str, raw: &[u8], metadata: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "schemaVersion": REQUEST,
            "adapter": adapter,
            "metadata": metadata,
            "separator": null,
            "rawBase64": STANDARD.encode(raw),
        }))
        .unwrap()
    }

    fn cli_metadata() -> Value {
        json!({
            "kind": "cli",
            "slug": "fixture-docs",
            "name": "Fixture Docs",
            "publisher": {"id":"fixture","displayName":"Fixture"},
            "homepage": "https://docs.example.invalid",
            "upstreamVersion": "unspecified",
            "executable": "fixture-docs",
            "launcher": "",
            "package": "",
        })
    }

    #[test]
    fn snapshot_path_final_lf_preserves_refusal_precedence() {
        let input =
            br#"{"schemaVersion":"guard.cli-surface.v1","commands":[{"path":["docs","list"]}]}"#;
        let fresh = evaluate(&request("cli", input, cli_metadata())).unwrap();
        let replay = |value: &Value| {
            let bytes = serde_json::to_vec(value).unwrap();
            evaluate(&request("snapshot", &bytes, Value::Null)).unwrap()
        };
        for field in ["flags", "optionsWithValues"] {
            let mut snapshot = fresh["discovery"].clone();
            snapshot["operations"][0][field] = json!(["--format\n"]);
            assert_eq!(
                replay(&snapshot)["error"]["code"],
                "invalid_text",
                "{field}"
            );
        }
        let mut slug = fresh["discovery"].clone();
        slug["metadata"]["slug"] = json!("fixture-docs\n");
        assert_eq!(replay(&slug)["error"]["code"], "invalid_text");

        let mut operation_id = fresh["discovery"].clone();
        let id = operation_id["operations"][0]["id"].as_str().unwrap();
        operation_id["operations"][0]["id"] = json!(format!("{id}\n"));
        assert_eq!(replay(&operation_id)["error"]["code"], "operation_identity");

        let mut snapshot = fresh["discovery"].clone();
        snapshot["operations"][0]["path"][1] = json!("list\n");
        let malformed = replay(&snapshot);
        assert!(malformed.get("discovery").is_none());
        assert_eq!(malformed["error"]["code"], "invalid_text");
        snapshot["metadata"]["homepage"] = json!("http://example.invalid/notes");
        assert_eq!(replay(&snapshot)["error"]["code"], "invalid_reference");
        snapshot["metadata"]["unexpected"] = json!("note");
        assert_eq!(replay(&snapshot)["error"]["code"], "invalid_contract");
    }

    #[test]
    fn fresh_metadata_is_canonical_and_replayable() {
        let input = br#"{"schemaVersion":"guard.cli-surface.v1","commands":[{"path":["list"]}]}"#;
        let mut metadata = cli_metadata();
        metadata["description"] = json!("");
        metadata["license"] = json!("");
        let fresh = evaluate(&request("cli", input, metadata.clone())).unwrap();
        let expected = evaluate(&request("cli", input, cli_metadata())).unwrap();
        assert_eq!(fresh, expected);
        assert!(fresh["discovery"]["metadata"].get("description").is_none());
        assert!(fresh["discovery"]["metadata"].get("license").is_none());
        let serialized = serde_json::to_vec(&fresh["discovery"]).unwrap();
        let replayed = evaluate(&request("snapshot", &serialized, Value::Null)).unwrap();
        assert_eq!(fresh, replayed);

        metadata["extra"] = json!("unexpected");
        let invalid = evaluate(&request("cli", input, metadata)).unwrap();
        assert_eq!(invalid["error"]["code"], "invalid_contract");
    }

    #[test]
    fn holds_maximum_inherited_flag_projection_inside_the_reply_bound() {
        let flags: Vec<_> = (0..128)
            .map(|i| format!("--flag-{i:03}-{}", "x".repeat(53)))
            .collect();
        let commands: Vec<_> = (0..256)
            .map(|i| json!({"path":[format!("read-{i}")]}))
            .collect();
        let raw = serde_json::to_vec(&json!({
            "schemaVersion": "guard.cli-surface.v1",
            "flags": flags,
            "commands": commands,
        }))
        .unwrap();
        let response = evaluate(&request("cli", &raw, cli_metadata())).unwrap();
        let operations = response["discovery"]["operations"].as_array().unwrap();
        assert_eq!(operations.len(), 256);
        assert!(operations
            .iter()
            .all(|op| op["flags"].as_array().unwrap().len() == 128));
        let encoded = serde_json::to_vec(&response).unwrap();
        assert!(encoded.len() > INPUT);
        assert!(encoded.len() < 4 * INPUT);
    }

    #[test]
    fn fresh_mcp_is_not_an_enabled_operation() {
        let raw = b"{\"tools\": []}";
        let metadata = json!({
            "kind":"mcp","slug":"fixture-docs","name":"Fixture Docs",
            "publisher":{"id":"fixture","displayName":"Fixture"},
            "homepage":"https://docs.example.invalid","upstreamVersion":"unspecified",
            "executable":"","launcher":"npx","package":"@example/fixture-docs"
        });
        let output = evaluate(&request("mcp", raw, metadata)).unwrap();
        assert_eq!(output["error"]["code"], "unknown_adapter");
        assert!(output.get("discovery").is_none());
    }
}
