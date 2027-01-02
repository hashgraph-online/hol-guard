//! Pure Gemini scanner category from host-owned structural facts.
use serde::Deserialize;
use serde_json::{json, Value};
use std::io;

use super::slot;

const MANIFEST: &str = "__hol_scanner_slot_0__";
const HOOKS: &str = "__hol_scanner_slot_1__";
const MAX_FACTS: usize = 512;
const MAX_VERSION: usize = 4096;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Context {
    Absent,
    Present,
    Unsafe,
    Missing,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mcp {
    Absent,
    Object,
    Invalid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Facts {
    name_present: bool,
    // None represents a missing, non-string or blank version. The host maps
    // Unicode decimal characters to 0 and all others to a finite alphabet.
    decimal_version: Option<String>,
    command_valid: Vec<bool>,
    context: Context,
    mcp: Mcp,
    exclude_tools_valid: bool,
    hooks_incomplete: bool,
    transport_hardened: Vec<bool>,
}

fn semver(value: &str) -> bool {
    // Python's anchored regex uses $ rather than fullmatch, so one final LF
    // is accepted. Unicode digits were mapped by the host before dispatch.
    let body = value.strip_suffix('\n').unwrap_or(value);
    let mut fields = body.split('.');
    (0..3).all(|_| {
        fields
            .next()
            .is_some_and(|field| !field.is_empty() && field.bytes().all(|byte| byte == b'0'))
    }) && fields.next().is_none()
}

fn finding(
    rule: &str,
    severity: &str,
    category: &str,
    title: &str,
    description: &str,
    remediation: &str,
    path: &str,
) -> Value {
    json!({
        "rule_id":rule,"severity":severity,"category":category,"title":title,
        "description":description,"remediation":remediation,"file_path":path,
        "line_number":null,"source":"native",
    })
}

fn check(name: &str, max: u32, message: &str, findings: Vec<Value>) -> Value {
    let passed = findings.is_empty();
    json!({
        "name":name,"passed":passed,"points":if passed {max} else {0},
        "max_points":max,"message":message,"findings":findings,
        "applicable":true,"completed":true,
    })
}

fn unavailable(name: &str, message: &str) -> Value {
    let mut row = check(name, 0, message, Vec::new());
    row["applicable"] = json!(false);
    row
}

fn required(facts: &Facts) -> Value {
    let name = "Gemini manifest required fields";
    let mut findings = Vec::new();
    let mut missing = Vec::new();
    for (field, present) in [
        ("name", facts.name_present),
        ("version", facts.decimal_version.is_some()),
    ] {
        if !present {
            missing.push(field);
            findings.push(finding(
                &format!("GEMINI_FIELD_MISSING_{}", field.to_uppercase()),
                "medium",
                "gemini",
                &format!("Gemini field \"{field}\" missing"),
                &format!("Gemini extension manifest requires a \"{field}\" string."),
                &format!("Add \"{field}\" to gemini-extension.json."),
                MANIFEST,
            ));
        }
    }
    if facts
        .decimal_version
        .as_deref()
        .is_some_and(|version| !semver(version))
    {
        missing.push("version-semver");
        findings.push(finding(
            "GEMINI_VERSION_BAD_SEMVER",
            "low",
            "gemini",
            "Gemini extension version is not semver",
            &format!(
                "Gemini extension version \"{}\" should match X.Y.Z.",
                slot(2)
            ),
            "Update gemini-extension.json version to semver.",
            MANIFEST,
        ));
    }
    let message = if missing.is_empty() {
        "Gemini manifest has required fields.".to_owned()
    } else {
        format!("Gemini manifest issues: {}", missing.join(", "))
    };
    check(name, 5, &message, findings)
}

fn commands(facts: &Facts) -> Value {
    commands_slice(&facts.command_valid)
}

fn commands_slice(validity: &[bool]) -> Value {
    let name = "Gemini command TOML files parse";
    if validity.is_empty() {
        return unavailable(name, "No Gemini command TOML files detected.");
    }
    let slots: Vec<_> = validity
        .iter()
        .enumerate()
        .filter(|(_, valid)| !**valid)
        .map(|(i, _)| slot(i + 4))
        .collect();
    let findings = slots
        .iter()
        .map(|path| {
            finding(
                "GEMINI_COMMAND_TOML_INVALID",
                "medium",
                "gemini",
                "Gemini command TOML is invalid",
                &format!("{path} is not valid TOML."),
                "Fix TOML syntax in the command file.",
                path,
            )
        })
        .collect();
    let message = if slots.is_empty() {
        "Gemini command TOML files parse successfully.".to_owned()
    } else {
        format!(
            "Invalid Gemini command TOML files: {}",
            slots
                .iter()
                .take(3)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    check(name, 5, &message, findings)
}

fn context_and_mcp(facts: &Facts) -> Value {
    let mut findings = Vec::new();
    match facts.context {
        Context::Unsafe => findings.push(finding(
            "GEMINI_CONTEXT_FILE_UNSAFE",
            "medium",
            "gemini",
            "Gemini context file path is unsafe",
            &format!(
                "contextFileName must stay within the repository root; received \"{}\".",
                slot(3)
            ),
            "Use a relative in-repository path for contextFileName.",
            MANIFEST,
        )),
        Context::Missing => findings.push(finding(
            "GEMINI_CONTEXT_FILE_MISSING",
            "low",
            "gemini",
            "Gemini context file is missing",
            &format!(
                "contextFileName points to \"{}\", but that file is missing.",
                slot(3)
            ),
            "Add the context file or remove contextFileName.",
            MANIFEST,
        )),
        Context::Absent | Context::Present => {}
    }
    if matches!(facts.mcp, Mcp::Invalid) {
        findings.push(finding(
            "GEMINI_MCP_SERVERS_INVALID",
            "medium",
            "gemini",
            "Gemini mcpServers must be an object",
            "The mcpServers field should be a JSON object keyed by server name.",
            "Update mcpServers to an object in gemini-extension.json.",
            MANIFEST,
        ));
    }
    if !facts.exclude_tools_valid {
        findings.push(finding(
            "GEMINI_EXCLUDE_TOOLS_INVALID",
            "low",
            "gemini",
            "Gemini excludeTools must be an array of strings",
            "excludeTools should list command names as string values.",
            "Fix excludeTools in gemini-extension.json.",
            MANIFEST,
        ));
    }
    let message = if findings.is_empty() {
        "Gemini context and MCP fields are valid.".to_owned()
    } else {
        format!("Gemini manifest context/MCP issues: {}", findings.len())
    };
    check("Gemini context and MCP shape", 5, &message, findings)
}

fn hooks() -> Value {
    let mut row = check(
        "Gemini extension hook configuration",
        0,
        "Gemini extension hook declarations could not be fully checked",
        vec![finding(
            "GEMINI_HOOKS_UNCHECKED",
            "info",
            "gemini",
            "Gemini hook coverage is incomplete",
            "The hook file is unreadable, malformed, or contains unsupported declarations.",
            "Use the Gemini CLI hook schema in a readable file inside the extension.",
            HOOKS,
        )],
    );
    row["completed"] = json!(false);
    row
}

fn transport(facts: &Facts) -> Value {
    transport_at(&facts.transport_hardened, 0)
}

fn transport_at(hardened: &[bool], offset: usize) -> Value {
    let name = "MCP remote transports are hardened";
    if hardened.is_empty() {
        return unavailable(name, "The configuration declares no remote MCP URLs.");
    }
    let findings: Vec<_> = hardened
        .iter()
        .enumerate()
        .filter(|(_, valid)| !**valid)
        .map(|(i, _)| {
            finding(
                "MCP_REMOTE_URL_INSECURE",
                "high",
                "security",
                "MCP remote transport uses an insecure URL",
                &format!(
                    "Remote endpoint declaration {} requires a valid HTTPS or loopback HTTP URL.",
                    offset + i + 1
                ),
                "Use HTTPS and keep credentials out of URLs. Reserve HTTP for localhost.",
                MANIFEST,
            )
        })
        .collect();
    let message = if findings.is_empty() {
        "Remote MCP URLs use hardened transports or stay on loopback for local development."
            .to_owned()
    } else {
        format!(
            "Insecure or invalid MCP remote URL declarations: {}.",
            findings.len()
        )
    };
    check(name, 4, &message, findings)
}

fn evaluate_facts(facts: &Facts) -> io::Result<Vec<Value>> {
    evaluate_bounded_facts(facts, MAX_FACTS, MAX_VERSION)
}
fn evaluate_bounded_facts(
    facts: &Facts,
    max_facts: usize,
    max_version: usize,
) -> io::Result<Vec<Value>> {
    if facts.command_valid.len() > max_facts
        || facts.transport_hardened.len() > max_facts
        || (!matches!(facts.mcp, Mcp::Object) && !facts.transport_hardened.is_empty())
        || facts.decimal_version.as_ref().is_some_and(|value| {
            value.is_empty()
                || value.len() > max_version
                || !value
                    .bytes()
                    .all(|b| matches!(b, b'0' | b'.' | b'x' | b'\n'))
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Gemini scanner facts",
        ));
    }
    let mut rows = vec![required(facts), commands(facts), context_and_mcp(facts)];
    if facts.hooks_incomplete {
        rows.push(hooks());
    }
    if matches!(facts.mcp, Mcp::Object) {
        rows.push(transport(facts));
    }
    Ok(rows)
}

pub(crate) fn evaluate(value: Value, slot_count: usize) -> Result<Value, &'static str> {
    evaluate_bounded(value, slot_count, MAX_FACTS, MAX_VERSION)
}
pub(crate) fn evaluate_bounded(
    value: Value,
    slot_count: usize,
    max_facts: usize,
    max_version: usize,
) -> Result<Value, &'static str> {
    if !value
        .as_object()
        .is_some_and(|fields| fields.len() == 8 && fields.contains_key("decimal_version"))
    {
        return Err("invalid Gemini scanner facts");
    }
    let facts: Facts = serde_json::from_value(value).map_err(|_| "invalid Gemini scanner facts")?;
    if slot_count != 4 + facts.command_valid.len() {
        return Err("invalid Gemini scanner slots");
    }
    evaluate_bounded_facts(&facts, max_facts, max_version)
        .map(Value::Array)
        .map_err(|_| "invalid Gemini scanner facts")
}

#[path = "scanner_category_gemini_chunks.rs"]
mod chunks;
pub(crate) use chunks::{chunk, summary};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finite_decimal_matches_historical_terminal_lf_and_rejects_other_shapes() {
        for valid in ["0.0.0", "00.0.000", "0.0.0\n"] {
            assert!(semver(valid), "{valid:?}");
        }
        for invalid in [
            "0.0.0\n\n",
            "0.0.0x",
            "0.0",
            "0..0",
            "x.0.0",
            "0.0.0.0",
            "\n0.0.0",
        ] {
            assert!(!semver(invalid), "{invalid:?}");
        }
    }
    fn render_slots(value: &mut Value, slots: &[Value]) {
        match value {
            Value::Array(items) => items.iter_mut().for_each(|v| render_slots(v, slots)),
            Value::Object(items) => items.values_mut().for_each(|v| render_slots(v, slots)),
            Value::String(value) => {
                const PREFIX: &str = "__hol_scanner_slot_";
                let mut rest = value.as_str();
                let mut rendered = String::new();
                while let Some((before, after)) = rest.split_once(PREFIX) {
                    rendered.push_str(before);
                    let (index, tail) = after.split_once("__").unwrap();
                    let index = index.parse::<usize>().unwrap();
                    rendered.push_str(slots[index].as_str().unwrap());
                    rest = tail;
                }
                rendered.push_str(rest);
                *value = rendered;
            }
            _ => {}
        }
    }

    #[test]
    fn category_matches_frozen_actual_python_oracle_without_private_labels() {
        let fixtures: Value =
            serde_json::from_str(include_str!("scanner_category_gemini_oracle.json")).unwrap();
        for (i, fixture) in fixtures.as_array().unwrap().iter().enumerate() {
            let slots = fixture["slots"].as_array().unwrap();
            let mut actual = evaluate(fixture["facts"].clone(), slots.len()).unwrap();
            render_slots(&mut actual, slots);
            assert_eq!(actual, fixture["expected"], "fixture {i}");
        }
    }

    #[test]
    fn category_rejects_inconsistent_or_oversized_facts_and_slot_counts() {
        let fixtures: Value =
            serde_json::from_str(include_str!("scanner_category_gemini_oracle.json")).unwrap();
        let value = fixtures[0]["facts"].clone();
        assert!(evaluate(value.clone(), 3).is_err());
        let mut bad = value.clone();
        bad["transport_hardened"] = json!([true]);
        assert!(evaluate(bad, 4).is_err());
        let mut bad = value.clone();
        bad["decimal_version"] = json!("1.2.3");
        assert!(evaluate(bad, 4).is_err());
        let mut bad = value.clone();
        bad.as_object_mut().unwrap().remove("decimal_version");
        assert!(evaluate(bad, 4).is_err());
        let mut bad = value.clone();
        bad["unknown"] = json!(true);
        assert!(evaluate(bad, 4).is_err());
        let mut bad = value;
        bad["command_valid"] = json!(vec![true; MAX_FACTS + 1]);
        assert!(evaluate(bad, MAX_FACTS + 5).is_err());
    }
}
