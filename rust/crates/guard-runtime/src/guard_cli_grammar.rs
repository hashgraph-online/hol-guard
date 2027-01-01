//! Canonical argument grammar shared by the native runtime and compatibility wheel.
//! This command reports the bundled grammar identity; it never runs its commands.
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub(crate) const COMMAND: &str = "guard-cli-grammar";
const SCHEMA: &str = "guard.cli-grammar.v1";
const CLOUD: &str =
    include_str!("../../../../src/codex_plugin_scanner/guard/contracts/data/cli/cloud.v1.json");
const POLICY: &str =
    include_str!("../../../../src/codex_plugin_scanner/guard/contracts/data/cli/policy.v1.json");
const LOCAL: &str =
    include_str!("../../../../src/codex_plugin_scanner/guard/contracts/data/cli/local.v1.json");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    group: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grammar {
    schema: String,
    group: String,
    operations: Vec<Value>,
}

fn grammar(group: &str) -> Option<(&'static str, Grammar)> {
    let raw = match group {
        "cloud" => CLOUD,
        "policy" => POLICY,
        "local" => LOCAL,
        _ => return None,
    };
    if raw.len() > 256 * 1024 || raw.contains('\r') {
        return None;
    }
    let grammar: Grammar = serde_json::from_str(raw).ok()?;
    if grammar.schema != SCHEMA || grammar.group != group || grammar.operations.len() > 512 {
        return None;
    }
    Some((raw, grammar))
}

const METHODS: [&str; 5] = [
    "add_parser",
    "add_subparsers",
    "add_mutually_exclusive_group",
    "add_argument",
    "set_defaults",
];

fn root_commands(grammar: &Grammar) -> Option<Vec<String>> {
    let mut names = Vec::new();
    for op in &grammar.operations {
        let fields = op.as_object()?;
        if let Some(method) = fields.get("method") {
            if !METHODS.contains(&method.as_str()?) {
                return None;
            }
            if method == "add_parser" && fields.get("target")?.as_str()? == "guard_subparsers" {
                let name = fields
                    .get("args")?
                    .as_array()?
                    .first()?
                    .get("literal")?
                    .as_str()?;
                if names.iter().any(|existing| existing == name) {
                    return None;
                }
                names.push(name.to_owned());
            }
        } else if !(fields.contains_key("helper")
            || (grammar.group == "cloud" && fields.contains_key("hide"))
            || (grammar.group == "local" && fields.contains_key("import_runtime_parser")))
        {
            return None;
        }
    }
    Some(names)
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    const INVALID: &str = "invalid packaged Guard CLI grammar request";
    if bytes.len() > 1024 {
        return Err(INVALID.into());
    }
    let request: Request = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if request.schema != SCHEMA {
        return Err(INVALID.into());
    }
    let (raw, grammar) = grammar(&request.group).ok_or(INVALID)?;
    let names = root_commands(&grammar).ok_or(INVALID)?;
    Ok(json!({
        "schema": SCHEMA, "group": grammar.group,
        "sha256": format!("{:x}", Sha256::digest(raw.as_bytes())),
        "operations": grammar.operations.len(), "root_commands": names,
    }))
}

#[test]
fn grammar_groups_are_bounded_and_have_unique_root_commands() {
    for (group, commands, ops) in [("cloud", 21, 268), ("policy", 8, 244), ("local", 33, 308)] {
        let (raw, grammar) = grammar(group).unwrap();
        assert_eq!(grammar.operations.len(), ops);
        assert_eq!(root_commands(&grammar).unwrap().len(), commands);
        assert!(raw.lines().count() <= 500);
    }
    assert!(project(br#"{"schema":"guard.cli-grammar.v1","group":"unknown"}"#).is_err());
    assert!(project(br#"{"schema":"guard.cli-grammar.v1","group":"local","extra":0}"#).is_err());
}
