//! Operational security category scoring over opaque local observations.
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::OnceLock,
};

const INVALID: &str = "invalid operational security category facts";
const TABLE: &str = include_str!(
    "../../../../src/codex_plugin_scanner/guard/contracts/data/scanner/operational-security.v1.json"
);
const ORDER: [&str; 6] = [
    "actions",
    "permissions",
    "checkout",
    "dependabot",
    "lockfiles",
    "npm-install",
];
type CheckRow = (String, u8, bool, bool, bool, String);
type IssueRow = (String, String, String, String, String);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rubric {
    schema: String,
    checks: BTreeMap<String, BTreeMap<String, CheckRow>>,
    issues: BTreeMap<String, IssueRow>,
    npm_events: Vec<String>,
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
    completed: bool,
    issues: Vec<Issue>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issue {
    kind: String,
    path: usize,
    reference: Option<usize>,
    events: Vec<String>,
    line: Option<u64>,
}

fn rubric() -> Result<&'static Rubric, &'static str> {
    static RUBRIC: OnceLock<Result<Rubric, &'static str>> = OnceLock::new();
    RUBRIC
        .get_or_init(|| {
            let table: Rubric = serde_json::from_str(TABLE).map_err(|_| INVALID)?;
            if table.schema != "guard.operational-security-rubric.v1"
                || table.checks.len() != ORDER.len()
                || ORDER.iter().any(|key| !table.checks.contains_key(*key))
                || table.issues.len() != 8
                || table.npm_events.len() != 7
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

fn issue_shape(row: &Observation, issue: &Issue, table: &Rubric) -> bool {
    let kind = issue.kind.as_str();
    let permitted = match (row.check.as_str(), row.state.as_str()) {
        ("actions", "fail") => kind == "unpinned",
        ("permissions", "fail") => kind == "write-all",
        ("checkout", "fail") => kind == "checkout",
        ("dependabot", "missing") => kind == "dependabot-missing",
        ("dependabot", "no-actions") => kind == "dependabot-actions",
        ("lockfiles", "fail") => kind == "lockfile",
        ("npm-install", "observed") => matches!(kind, "lifecycle" | "gyp"),
        _ => false,
    };
    let events = table
        .npm_events
        .iter()
        .filter(|event| issue.events.contains(event))
        .cloned()
        .collect::<Vec<_>>();
    permitted
        && (issue.reference.is_some() == (kind == "unpinned"))
        && (issue.line.is_some() == matches!(kind, "unpinned" | "write-all"))
        && issue.line.is_none_or(|line| line > 0)
        && (if kind == "lifecycle" {
            !events.is_empty() && events == issue.events
        } else {
            issue.events.is_empty()
        })
}

fn check(row: Observation, table: &Rubric) -> Result<Value, &'static str> {
    let (name, maximum, mut passed, applicable, mut completed, template) = table
        .checks
        .get(&row.check)
        .and_then(|states| states.get(&row.state))
        .cloned()
        .ok_or(INVALID)?;
    let npm = row.check == "npm-install" && row.state == "observed";
    if (!npm && row.completed != completed)
        || row
            .issues
            .iter()
            .any(|issue| !issue_shape(&row, issue, table))
        || (matches!(row.state.as_str(), "missing" | "no-actions") && row.issues.len() != 1)
        || (row.state == "fail" && row.check != "lockfiles" && row.issues.is_empty())
        || (row.check == "lockfiles" && row.issues.len() > 3)
        || (npm
            && !matches!(
                row.issues
                    .iter()
                    .map(|i| i.kind.as_str())
                    .collect::<Vec<_>>()
                    .as_slice(),
                [] | ["lifecycle"] | ["gyp"] | ["lifecycle", "gyp"]
            ))
    {
        return Err(INVALID);
    }
    let mut findings = Vec::new();
    let mut details = Vec::new();
    let mut descriptions = Vec::new();
    for issue in row.issues {
        let (rule, severity, title, description, remediation) =
            table.issues.get(&issue.kind).ok_or(INVALID)?;
        let path = slot(issue.path);
        let reference = issue.reference.map(slot).unwrap_or_default();
        let events = format!(
            "package.json declares these npm install lifecycle scripts: {}.",
            issue.events.join(", ")
        );
        let description = description
            .replace("{path}", &path)
            .replace("{reference}", &reference)
            .replace("{events}", &events);
        if row.check == "actions" {
            if details.len() < 3 {
                details.push(format!("{path}:{reference}"));
            }
        } else {
            details.push(path.clone());
        }
        descriptions.push(description.clone());
        findings.push(json!({
            "rule_id":rule,"severity":severity,"category":"operational-security","title":title,
            "description":description,"remediation":remediation,"file_path":path,"line_number":issue.line,"source":"native"
        }));
    }
    let message = if npm {
        passed = row.completed;
        completed = row.completed;
        if !completed {
            "Some npm install lifecycle declarations could not be inspected.".to_owned()
        } else if descriptions.is_empty() {
            "No npm install lifecycle hooks found.".to_owned()
        } else {
            descriptions.join(" ")
        }
    } else {
        template.replace("{issues}", &details.join(", "))
    };
    Ok(
        json!({"name":name,"passed":passed,"max_points":maximum,"points":if passed {maximum} else {0},
        "message":message,"applicable":applicable,"completed":completed,"findings":findings}),
    )
}

pub(super) fn evaluate(value: Value, slot_count: usize) -> Result<Value, &'static str> {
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
            row.issues
                .iter()
                .flat_map(|issue| [Some(issue.path), issue.reference].into_iter().flatten())
        })
        .collect();
    if used.len() != slot_count || used.iter().any(|&n| n >= slot_count) {
        return Err(INVALID);
    }
    let table = rubric()?;
    facts
        .checks
        .into_iter()
        .map(|row| check(row, table))
        .collect::<Result<Vec<_>, _>>()
        .map(Value::Array)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> Value {
        json!({"rubric_sha256":format!("{:x}",Sha256::digest(TABLE.as_bytes())),
        "checks":[
            {"check":"actions","state":"fail","completed":true,"issues":[{"kind":"unpinned","path":0,"reference":1,"events":[],"line":7}]},
            {"check":"permissions","state":"pass","completed":true,"issues":[]},
            {"check":"checkout","state":"pass","completed":true,"issues":[]},
            {"check":"dependabot","state":"missing","completed":true,"issues":[{"kind":"dependabot-missing","path":2,"reference":null,"events":[],"line":null}]},
            {"check":"lockfiles","state":"pass","completed":true,"issues":[]},
            {"check":"npm-install","state":"observed","completed":true,"issues":[{"kind":"lifecycle","path":3,"reference":null,"events":["preinstall","install"],"line":null}]}
        ]})
    }

    #[test]
    fn preserves_lines_and_passing_info_findings() {
        let out = evaluate(facts(), 4).unwrap();
        assert_eq!(out[0]["findings"][0]["line_number"], 7);
        assert_eq!(
            out[0]["message"],
            "Unpinned GitHub Actions found: __hol_scanner_slot_0__:__hol_scanner_slot_1__"
        );
        assert_eq!(out[5]["passed"], true);
        assert_eq!(out[5]["findings"][0]["severity"], "info");
        assert_eq!(
            out[5]["message"],
            "package.json declares these npm install lifecycle scripts: preinstall, install."
        );
    }

    #[test]
    fn rejects_invalid_locations_and_events() {
        for (index, key, value) in [
            (0, "line", json!(0)),
            (0, "line", json!(null)),
            (0, "reference", json!(null)),
            (5, "events", json!(["install", "preinstall"])),
            (5, "events", json!(["install", "unknown"])),
        ] {
            let mut input = facts();
            input["checks"][index]["issues"][0][key] = value;
            assert!(evaluate(input, 4).is_err());
        }
    }
}
