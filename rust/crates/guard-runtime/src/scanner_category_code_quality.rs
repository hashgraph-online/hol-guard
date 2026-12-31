//! Complete code quality scoring over exact host-observed ordered finding kinds.
use std::collections::BTreeSet;

use serde::Deserialize;
use serde_json::{json, Value};

const INVALID: &str = "invalid code quality category facts";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Dynamic {
    display_slot: usize,
    path_slot: usize,
    constructor: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Facts {
    dynamic: Vec<Dynamic>,
    shell: Vec<usize>,
}

fn slot(index: usize) -> String {
    format!("__hol_scanner_slot_{index}__")
}

fn finding(rule: &str, title: &str, description: String, remediation: &str, path: usize) -> Value {
    json!({
        "rule_id": rule,
        "severity": "high",
        "category": "code-quality",
        "title": title,
        "description": description,
        "remediation": remediation,
        "file_path": slot(path),
        "line_number": null,
        "source": "native",
    })
}

fn check(name: &str, message: String, findings: Vec<Value>) -> Value {
    let passed = findings.is_empty();
    json!({
        "name": name,
        "passed": passed,
        "points": if passed { 5 } else { 0 },
        "max_points": 5,
        "message": message,
        "findings": findings,
        "applicable": true,
        "completed": true,
    })
}

fn dynamic_check(rows: &[Dynamic]) -> Value {
    let mut entries = Vec::new();
    let mut findings = Vec::new();
    for row in rows {
        let kind = if row.constructor {
            "new Function()"
        } else {
            "eval()"
        };
        let entry = format!("{}: {kind}", slot(row.display_slot));
        findings.push(finding(
            "DANGEROUS_DYNAMIC_EXECUTION",
            "Dynamic code execution detected",
            format!("{entry} uses eval() or new Function()."),
            "Remove dynamic code evaluation and replace it with explicit control flow.",
            row.path_slot,
        ));
        if entries.len() < 3 {
            entries.push(entry);
        }
    }
    let message = if entries.is_empty() {
        "No eval() or new Function() usage detected".to_owned()
    } else {
        format!("Found: {}", entries.join(", "))
    };
    check("No eval or Function constructor", message, findings)
}

fn shell_check(rows: &[usize]) -> Value {
    let mut labels = Vec::new();
    let mut findings = Vec::new();
    for &location in rows {
        let label = slot(location);
        findings.push(finding(
            "SHELL_INJECTION_PATTERN",
            "Potential shell injection pattern detected",
            format!("{label} interpolates untrusted values into a shell execution call."),
            "Pass arguments as structured arrays and validate user-controlled input before execution.",
            location,
        ));
        labels.push(label);
    }
    let message = if labels.is_empty() {
        "No shell injection patterns detected".to_owned()
    } else {
        format!("Shell injection patterns in: {}", labels.join(", "))
    };
    check("No shell injection patterns", message, findings)
}

pub(super) fn evaluate(facts: Value, slots: usize) -> Result<Vec<Value>, &'static str> {
    let facts: Facts = serde_json::from_value(facts).map_err(|_| INVALID)?;
    let used: BTreeSet<_> = facts
        .dynamic
        .iter()
        .flat_map(|row| [row.display_slot, row.path_slot])
        .chain(facts.shell.iter().copied())
        .collect();
    if used.len() != slots || used.iter().any(|&index| index >= slots) {
        return Err(INVALID);
    }
    Ok(vec![
        dynamic_check(&facts.dynamic),
        shell_check(&facts.shell),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_quality_matches_actual_python_oracle_without_private_labels() {
        let rows: Vec<Value> = serde_json::from_str(include_str!(
            "../testdata/scanner_category_code_quality_parity.json"
        ))
        .unwrap();
        for row in rows {
            let slots = usize::try_from(row["slot_count"].as_u64().unwrap()).unwrap();
            assert_eq!(
                json!(evaluate(row["facts"].clone(), slots).unwrap()),
                row["checks"]
            );
        }
    }

    #[test]
    fn code_quality_refuses_malformed_or_unused_slots() {
        for (facts, slots) in [
            (json!({"dynamic":[],"shell":[],"extra":true}), 0),
            (json!({"dynamic":[],"shell":[]}), 1),
            (json!({"dynamic":[],"shell":[1]}), 1),
            (
                json!({"dynamic":[{"display_slot":0,"path_slot":0,"constructor":"true"}],"shell":[]}),
                1,
            ),
            (
                json!({"dynamic":[{"display_slot":0,"path_slot":0,"constructor":false,"secret":"x"}],"shell":[]}),
                1,
            ),
            (
                json!({"dynamic":[{"display_slot":0,"path_slot":2,"constructor":true}],"shell":[]}),
                2,
            ),
        ] {
            assert_eq!(evaluate(facts, slots).unwrap_err(), INVALID);
        }
    }
}
