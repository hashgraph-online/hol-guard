//! Kimi manifest, bundle paths, field shapes, and MCP declaration report.
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::OnceLock,
};

const INVALID: &str = "invalid Kimi category facts";
const TABLE: &str = include_str!(
    "../../../../src/codex_plugin_scanner/guard/contracts/data/scanner/kimi-category.v1.json"
);
const ORDER: [&str; 4] = ["manifest", "paths", "shapes", "mcp"];
type CheckRow = (String, u8, String, String, String);
type IssueRow = (String, String, String, String, String, usize);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rubric {
    schema: String,
    checks: BTreeMap<String, CheckRow>,
    issues: BTreeMap<String, IssueRow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Facts {
    rubric_sha256: String,
    checks: Vec<Observation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    check: String,
    label: usize,
    applicable: bool,
    issues: Vec<Issue>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issue {
    kind: String,
    arguments: Vec<usize>,
}

fn rubric() -> Result<&'static Rubric, &'static str> {
    static RUBRIC: OnceLock<Result<Rubric, &'static str>> = OnceLock::new();
    RUBRIC
        .get_or_init(|| {
            let rubric: Rubric = serde_json::from_str(TABLE).map_err(|_| INVALID)?;
            if rubric.schema != "guard.kimi-category-rubric.v1"
                || rubric.checks.len() != ORDER.len()
                || ORDER.iter().any(|key| !rubric.checks.contains_key(*key))
                || rubric.issues.len() != 26
            {
                return Err(INVALID);
            }
            Ok(rubric)
        })
        .as_ref()
        .map_err(|e| *e)
}

fn slot(n: usize) -> String {
    format!("__hol_scanner_slot_{n}__")
}

fn contains_kind(check: &str, kind: &str) -> bool {
    match check {
        "manifest" => matches!(
            kind,
            "manifest-invalid" | "name-invalid" | "version-invalid"
        ),
        "paths" => matches!(
            kind,
            "paths-invalid"
                | "path-unsafe-or-missing"
                | "path-symlink-unsupported"
                | "markdown-path-invalid"
                | "system-prompt-path-invalid"
        ),
        "shapes" => matches!(
            kind,
            "interface-invalid"
                | "session-start-invalid"
                | "system-prompt-invalid"
                | "unsupported-runtime-fields"
        ),
        "mcp" => matches!(
            kind,
            "mcp-servers-invalid"
                | "mcp-server-invalid"
                | "mcp-transport-invalid"
                | "mcp-command-dangerous"
                | "mcp-command-path-prefix"
                | "mcp-command-path-contained"
                | "mcp-command-symlink-unsupported"
                | "mcp-command-not-file"
                | "mcp-url-insecure"
                | "mcp-args-invalid"
                | "mcp-arg-path-prefix"
                | "mcp-arg-path-contained"
                | "mcp-env-invalid"
                | "mcp-cwd-invalid"
        ),
        _ => false,
    }
}

fn render(template: &str, arguments: &[usize]) -> String {
    let mut text = template.to_owned();
    for (index, argument) in arguments.iter().enumerate() {
        text = text.replace(&format!("{{{index}}}"), &slot(*argument));
    }
    text
}

fn finding(label: usize, issue: &Issue, table: &Rubric) -> Result<Value, &'static str> {
    let (rule, severity, title, description, remediation, arity) =
        table.issues.get(&issue.kind).ok_or(INVALID)?;
    if issue.arguments.len() != *arity {
        return Err(INVALID);
    }
    Ok(json!({
        "rule_id":rule,"severity":severity,"category":"kimi",
        "title":render(title,&issue.arguments),
        "description":render(description,&issue.arguments),
        "remediation":render(remediation,&issue.arguments),
        "file_path":slot(label),"line_number":null,"source":"native"
    }))
}

fn check(observation: Observation, table: &Rubric) -> Result<Value, &'static str> {
    let name = observation.check.as_str();
    let (title, points, absent, passed, failed) = table.checks.get(name).ok_or(INVALID)?;
    if (!observation.applicable && (name != "mcp" || !observation.issues.is_empty()))
        || observation
            .issues
            .iter()
            .any(|issue| !contains_kind(name, &issue.kind))
        || (observation.issues.iter().any(|issue| {
            matches!(
                issue.kind.as_str(),
                "manifest-invalid" | "mcp-servers-invalid"
            )
        }) && observation.issues.len() != 1)
    {
        return Err(INVALID);
    }
    let findings = observation
        .issues
        .iter()
        .map(|issue| finding(observation.label, issue, table))
        .collect::<Result<Vec<_>, _>>()?;
    let message = if !observation.applicable {
        absent.clone()
    } else if findings.is_empty() {
        passed.clone()
    } else {
        match observation.issues[0].kind.as_str() {
            "manifest-invalid" => format!(
                "Kimi manifest could not be parsed: {}.",
                slot(observation.issues[0].arguments[0])
            ),
            "mcp-servers-invalid" => findings[0]["description"]
                .as_str()
                .ok_or(INVALID)?
                .to_owned(),
            _ => failed.replace("{count}", &findings.len().to_string()),
        }
    };
    let maximum = if observation.applicable { *points } else { 0 };
    Ok(json!({
        "name":title,"passed":findings.is_empty(),"max_points":maximum,
        "points":if findings.is_empty(){maximum}else{0},"message":message,
        "applicable":observation.applicable,"completed":true,"findings":findings
    }))
}

pub(super) fn evaluate(value: Value, slot_count: usize) -> Result<Value, &'static str> {
    let facts: Facts = serde_json::from_value(value).map_err(|_| INVALID)?;
    let digest = format!("{:x}", Sha256::digest(TABLE.as_bytes()));
    if facts.rubric_sha256 != digest
        || facts.checks.len() != ORDER.len()
        || facts
            .checks
            .iter()
            .zip(ORDER)
            .any(|(row, expected)| row.check != expected)
    {
        return Err(INVALID);
    }
    let used: BTreeSet<_> = facts
        .checks
        .iter()
        .flat_map(|row| {
            std::iter::once(row.label).chain(
                row.issues
                    .iter()
                    .flat_map(|issue| issue.arguments.iter().copied()),
            )
        })
        .collect();
    if used.len() != slot_count || used.iter().copied().ne(0..slot_count) {
        return Err(INVALID);
    }
    let table = rubric()?;
    let checks = facts
        .checks
        .into_iter()
        .map(|row| check(row, table))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!(checks))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Value {
        json!({"rubric_sha256":format!("{:x}",Sha256::digest(TABLE.as_bytes())),"checks":[
            {"check":"manifest","label":0,"applicable":true,"issues":[{"kind":"manifest-invalid","arguments":[1]}]},
            {"check":"paths","label":0,"applicable":true,"issues":[{"kind":"path-unsafe-or-missing","arguments":[2,3]}]},
            {"check":"shapes","label":0,"applicable":true,"issues":[]},
            {"check":"mcp","label":0,"applicable":false,"issues":[]}
        ]})
    }

    #[test]
    fn ordered_full_category_with_opaque_slots() {
        let rows = evaluate(sample(), 4).unwrap();
        assert_eq!(
            rows[0]["message"],
            "Kimi manifest could not be parsed: __hol_scanner_slot_1__."
        );
        assert_eq!(rows[1]["findings"][0]["description"], "__hol_scanner_slot_2__ path \"__hol_scanner_slot_3__\" must resolve inside the plugin and exist.");
        assert_eq!(rows[2]["points"], 4);
        assert_eq!(rows[3]["applicable"], false);
        assert_eq!(rows[3]["max_points"], 0);
    }

    #[test]
    fn invalid_shape_and_slots_refuse() {
        for (row, issue) in [
            (0, json!({"kind":"manifest-invalid","arguments":[1,2]})),
            (1, json!({"kind":"mcp-env-invalid","arguments":[2,3]})),
            (
                1,
                json!({"kind":"path-unsafe-or-missing","arguments":[2,4]}),
            ),
        ] {
            let mut value = sample();
            value["checks"][row]["issues"][0] = issue;
            assert!(evaluate(value, 4).is_err());
        }
        assert!(evaluate(sample(), 5).is_err());
    }
}
