//! Complete best-practices category over bounded, opaque filesystem observations.
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::OnceLock,
};

const INVALID: &str = "invalid best-practices category facts";
const TABLE: &str = include_str!(
    "../../../../src/codex_plugin_scanner/guard/contracts/data/scanner/best-practices.v1.json"
);
const ORDER: [&str; 5] = ["readme", "skills", "frontmatter", "env", "ignore"];
type CheckRow = (String, u8, bool, bool, bool, String, Option<String>);
type IssueRow = (String, String, String, String, Option<String>);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rubric {
    schema: String,
    checks: BTreeMap<String, BTreeMap<String, CheckRow>>,
    issues: BTreeMap<String, IssueRow>,
    reasons: Vec<String>,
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
    state: String,
    label: Option<usize>,
    issues: Vec<Issue>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issue {
    path: usize,
    reason: Option<String>,
}

fn rubric() -> Result<&'static Rubric, &'static str> {
    static RUBRIC: OnceLock<Result<Rubric, &'static str>> = OnceLock::new();
    RUBRIC
        .get_or_init(|| {
            let table: Rubric = serde_json::from_str(TABLE).map_err(|_| INVALID)?;
            if table.schema != "guard.best-practices-rubric.v1"
                || table.checks.len() != ORDER.len()
                || ORDER.iter().any(|key| !table.checks.contains_key(*key))
                || table.issues.len() != 6
                || table.reasons.len() != 11
            {
                return Err(INVALID);
            }
            Ok(table)
        })
        .as_ref()
        .map_err(|e| *e)
}

fn slot(index: usize) -> String {
    format!("__hol_scanner_slot_{index}__")
}

fn check(row: Observation, table: &Rubric, offset: usize) -> Result<Value, &'static str> {
    let name = row.check.as_str();
    let state = row.state.as_str();
    let (title, maximum, passed, applicable, mut completed, message, rule) = table
        .checks
        .get(name)
        .and_then(|states| states.get(state))
        .cloned()
        .ok_or(INVALID)?;
    if row.label.is_some() != (name == "skills" && matches!(state, "pass" | "missing" | "ignored"))
    {
        return Err(INVALID);
    }
    let frontmatter = name == "frontmatter" && state == "invalid";
    let env = name == "env" && state == "found";
    let mut details = Vec::new();
    let mut findings = Vec::new();
    let unique: BTreeSet<_> = row.issues.iter().map(|issue| issue.path).collect();
    if unique.len() != row.issues.len() {
        return Err(INVALID);
    }
    if let Some(rule) = rule {
        let (severity, finding_title, description, remediation, fixed_path) =
            table.issues.get(&rule).ok_or(INVALID)?;
        if row.issues.is_empty()
            || (fixed_path.is_some() && row.issues.len() != 1)
            || (env && row.issues.len() > 3)
            || (!frontmatter && !env && fixed_path.is_none())
        {
            return Err(INVALID);
        }
        for issue in row.issues {
            let reason = if frontmatter {
                let reason = issue
                    .reason
                    .as_deref()
                    .filter(|reason| table.reasons.iter().any(|r| r == *reason))
                    .ok_or(INVALID)?;
                if reason == "file could not be read" {
                    completed = false;
                }
                reason
            } else {
                if issue.reason.is_some() {
                    return Err(INVALID);
                }
                ""
            };
            let path = slot(offset + issue.path);
            details.push(if frontmatter {
                format!("{path} ({reason})")
            } else {
                path.clone()
            });
            findings.push(json!({
                "rule_id":rule,"severity":severity,"category":"best-practices","title":finding_title,
                "description":description.replace("{path}", &path).replace("{reason}",reason),
                "remediation":remediation,"file_path":path,"line_number":null,"source":"native"
            }));
        }
    } else if !row.issues.is_empty() {
        return Err(INVALID);
    }
    let label = row
        .label
        .map(|label| slot(offset + label))
        .unwrap_or_default();
    let message = message
        .replace("{label}", &label)
        .replace("{issues}", &details.join(", "));
    Ok(json!({
        "name":title,"passed":passed,"max_points":maximum,"points":if passed {maximum} else {0},
        "message":message,
        "applicable":applicable,"completed":completed,"findings":findings
    }))
}

pub(super) fn evaluate(value: Value, slot_count: usize) -> Result<Value, &'static str> {
    evaluate_at(value, slot_count, 0)
}

pub(super) fn evaluate_at(
    value: Value,
    slot_count: usize,
    offset: usize,
) -> Result<Value, &'static str> {
    let facts: Facts = serde_json::from_value(value).map_err(|_| INVALID)?;
    if facts.rubric_sha256 != format!("{:x}", Sha256::digest(TABLE.as_bytes()))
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
            row.label
                .into_iter()
                .chain(row.issues.iter().map(|issue| issue.path))
        })
        .collect();
    if used.len() != slot_count || used.iter().any(|&n| n >= slot_count) {
        return Err(INVALID);
    }
    let table = rubric()?;
    facts
        .checks
        .into_iter()
        .map(|row| check(row, table, offset))
        .collect::<Result<Vec<_>, _>>()
        .map(Value::Array)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> Value {
        json!({"rubric_sha256":format!("{:x}",Sha256::digest(TABLE.as_bytes())),
        "checks":[
            {"check":"readme","state":"missing","label":null,"issues":[{"path":0,"reason":null}]},
            {"check":"skills","state":"type","label":null,"issues":[]},
            {"check":"frontmatter","state":"invalid","label":null,"issues":[{"path":1,"reason":"file could not be read"}]},
            {"check":"env","state":"pass","label":null,"issues":[]},
            {"check":"ignore","state":"pass","label":null,"issues":[]}
        ]})
    }

    #[test]
    fn records_incomplete_and_finding_free_failures() {
        let out = evaluate(facts(), 2).unwrap();
        assert_eq!(out[0]["points"], 0);
        assert_eq!(out[1]["passed"], false);
        assert_eq!(out[1]["findings"], json!([]));
        assert_eq!(out[2]["completed"], false);
        assert_eq!(out[2]["findings"][0]["file_path"], "__hol_scanner_slot_1__");
        assert_eq!(out[3]["points"], 3);
    }

    #[test]
    fn refuses_conflicting_facts() {
        for (index, key, value) in [
            (1, "state", json!("pass")),
            (0, "issues", json!([])),
            (2, "issues", json!([{"path":1,"reason":"unknown"}])),
            (4, "label", json!(0)),
            (
                2,
                "issues",
                json!([{"path":2,"reason":"file could not be read"}]),
            ),
        ] {
            let mut input = facts();
            input["checks"][index][key] = value;
            assert!(evaluate(input, 2).is_err());
        }
        assert!(evaluate(facts(), 3).is_err());
    }
}
