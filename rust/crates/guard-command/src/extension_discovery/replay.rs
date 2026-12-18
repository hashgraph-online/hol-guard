//! Verify a normalized snapshot's schema, operation identities and ordered digest.
//! In this proof, caller separately checks the original Metadata semantic contract.
use crate::extension_discovery::discovery_diagnostics::Diagnostic;
use crate::extension_discovery::{digest, snapshot, Fixture, Operation};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::LazyLock;

static SCHEMA: LazyLock<jsonschema::Validator> = LazyLock::new(|| {
    let document = serde_json::from_str(include_str!("discovery.fixture.schema.json"))
        .expect("bundled discovery schema");
    jsonschema::draft202012::new(&document).expect("bundled discovery schema compiles")
});

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Row {
    id: String,
    path: Vec<String>,
    name: String,
    flags: Vec<String>,
    options_with_values: Vec<String>,
    evidence_sha256: String,
    hints: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Input {
    metadata: Value,
    adapter: String,
    source_sha256: String,
    operations: Vec<Row>,
    limitations: Vec<String>,
    digest: String,
}

pub(super) fn validate_snapshot_shape(value: &Value) -> Result<(), Diagnostic> {
    if SCHEMA.is_valid(value) {
        Ok(())
    } else {
        Err(Diagnostic::contract())
    }
}

pub fn replay_diagnostic(value: Value) -> Result<Value, Diagnostic> {
    validate_snapshot_shape(&value)?;
    let root: Input = serde_json::from_value(value).map_err(|_| Diagnostic::contract())?;
    crate::extension_discovery::metadata::validate(&root.metadata)
        .map_err(|code| Diagnostic::metadata(code, root.metadata["kind"].as_str()))?;
    let mut evidence = BTreeMap::new();
    let mut ops = Vec::new();
    for row in root.operations {
        let key = (row.path.clone(), row.name.clone());
        let intermediate = Operation {
            path: row.path,
            name: row.name,
            flags: row.flags,
            options: row.options_with_values,
            evidence: Value::Null.into(),
            hints: vec![],
        };
        let mcp = root.metadata["kind"] == "mcp";
        // Schema checks bounds on each list, not the combined arity.
        if intermediate.flags.len() + intermediate.options.len() > 128 {
            return Err(Diagnostic::operation("operation_limit"));
        }
        for part in &intermediate.path {
            crate::extension_discovery::metadata::printable_text(Some(part), 64, false)
                .map_err(Diagnostic::operation)?;
            if !crate::extension_discovery::grammar(part, 64, b"_.:+-") {
                return Err(Diagnostic::operation("invalid_identifier"));
            }
        }
        for option in intermediate.flags.iter().chain(&intermediate.options) {
            crate::extension_discovery::metadata::printable_text(Some(option), 64, false)
                .map_err(Diagnostic::operation)?;
            if !crate::extension_discovery::option(option) {
                return Err(Diagnostic::operation("invalid_identifier"));
            }
        }
        if mcp
            && intermediate
                .flags
                .iter()
                .all(|flag| !intermediate.options.contains(flag))
        {
            crate::extension_discovery::metadata::printable_text(
                Some(&intermediate.name),
                128,
                false,
            )
            .map_err(Diagnostic::operation)?;
        }
        let checked = crate::extension_discovery::operation(intermediate.clone(), mcp)
            .map_err(Diagnostic::operation)?;
        if checked["id"] != row.id {
            return Err(Diagnostic::operation("operation_identity"));
        }
        // Do not reject duplicates yet. Python first checks all row identities,
        // then checks the adapter and inventory size, then diagnoses collisions.
        evidence.insert(key, (row.evidence_sha256, row.hints));
        ops.push(intermediate);
    }
    let result = snapshot(Fixture {
        metadata: root.metadata,
        adapter: root.adapter,
        source_sha256: root.source_sha256,
        operations: ops,
        limitations: root.limitations,
    })
    .map_err(Diagnostic::inventory)?;
    let Value::Object(mut normalized) = result else {
        return Err(Diagnostic::contract());
    };
    normalized.remove("digest");
    for row in normalized["operations"]
        .as_array_mut()
        .ok_or_else(Diagnostic::contract)?
    {
        let (sha, hints) = evidence
            .remove(&crate::extension_discovery::operation_key(row))
            .ok_or_else(|| Diagnostic::operation("operation_identity"))?;
        row["evidenceSha256"] = sha.into();
        row["hints"] = serde_json::to_value(hints).map_err(|_| Diagnostic::contract())?;
    }
    let mut value = Value::Object(normalized);
    let binding = digest(&value).map_err(Diagnostic::operation)?;
    if binding != root.digest {
        return Err(Diagnostic::operation("discovery_digest"));
    }
    value["digest"] = binding.into();
    Ok(value)
}
