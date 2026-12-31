//! Complete OpenCode score and ordered presentation over opaque local observations.
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::OnceLock,
};

const INVALID: &str = "invalid OpenCode category facts";
const TABLE: &str = include_str!(
    "../../../../src/codex_plugin_scanner/guard/contracts/data/scanner/opencode-category.v1.json"
);
const ORDER: [&str; 4] = ["config", "plugins", "commands", "mcp"];

type CheckRow = (String, u8, String, String, String);
type IssueRow = (String, String, String, String, String);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rubric {
    schema: String,
    checks: BTreeMap<String, CheckRow>,
    issues: BTreeMap<String, IssueRow>,
    reasons: BTreeMap<String, String>,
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
    kind: String,
    path: usize,
    value: Option<usize>,
    reason: Option<String>,
}

fn rubric() -> Result<&'static Rubric, &'static str> {
    static RUBRIC: OnceLock<Result<Rubric, &'static str>> = OnceLock::new();
    RUBRIC
        .get_or_init(|| {
            let rubric: Rubric = serde_json::from_str(TABLE).map_err(|_| INVALID)?;
            if rubric.schema != "guard.opencode-category-rubric.v1"
                || rubric.checks.len() != ORDER.len()
                || ORDER.iter().any(|key| !rubric.checks.contains_key(*key))
                || rubric.issues.len() != 8
                || rubric.reasons.len() != 6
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

fn issue_expected(check: &str, issue: &Issue, table: &Rubric) -> bool {
    let kind = issue.kind.as_str();
    let has_value = issue.value.is_some();
    let has_reason = issue.reason.is_some();
    match check {
        "config" => {
            matches!(kind, "config" | "package")
                && !has_value
                && issue
                    .reason
                    .as_ref()
                    .is_some_and(|reason| table.reasons.contains_key(reason))
        }
        "plugins" => {
            !has_reason
                && match kind {
                    "private" => !has_value,
                    "escape" | "missing" | "not-directory" => has_value,
                    _ => false,
                }
        }
        "commands" => kind == "command" && !has_value && !has_reason,
        "mcp" => kind == "mcp" && !has_value && !has_reason,
        _ => false,
    }
}

fn finding(issue: &Issue, table: &Rubric) -> Result<Value, &'static str> {
    let (rule, severity, title, description, remediation) =
        table.issues.get(&issue.kind).ok_or(INVALID)?;
    let path = slot(issue.path);
    let text = description
        .replace("{path}", &path)
        .replace("{value}", &issue.value.map(slot).unwrap_or_default())
        .replace(
            "{reason}",
            issue
                .reason
                .as_ref()
                .and_then(|r| table.reasons.get(r))
                .map(String::as_str)
                .unwrap_or(""),
        );
    Ok(
        json!({"rule_id":rule,"severity":severity,"category":"opencode","title":title,
        "description":text,"remediation":remediation,"file_path":path,"line_number":null,"source":"native"}),
    )
}

fn check(observation: Observation, table: &Rubric) -> Result<Value, &'static str> {
    let name = observation.check.as_str();
    let (title, points, none, passed, failed) = table.checks.get(name).ok_or(INVALID)?;
    let state = observation.state.as_str();
    if !matches!(state, "none" | "pass" | "fail")
        || (observation.issues.is_empty() != (state != "fail"))
        || (observation.label.is_some() != (name == "config" && state == "pass"))
        || (name == "mcp" && state == "fail" && observation.issues.len() != 1)
        || observation
            .issues
            .iter()
            .any(|item| !issue_expected(name, item, table))
    {
        return Err(INVALID);
    }
    let findings = observation
        .issues
        .iter()
        .map(|item| finding(item, table))
        .collect::<Result<Vec<_>, _>>()?;
    let message = match state {
        "none" => none.clone(),
        "pass" => passed.replace("{label}", &observation.label.map(slot).unwrap_or_default()),
        "fail" if name == "config" && findings.len() == 1 => findings[0]["description"]
            .as_str()
            .ok_or(INVALID)?
            .to_owned(),
        "fail" => failed.replace("{count}", &findings.len().to_string()),
        _ => return Err(INVALID),
    };
    let applicable = name == "config" || state != "none";
    let maximum = if applicable { *points } else { 0 };
    Ok(
        json!({"name":title,"passed":state!="fail","max_points":maximum,
        "points":if state=="fail"{0}else{maximum},"message":message,
        "applicable":applicable,"completed":true,"findings":findings}),
    )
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
            row.label.into_iter().chain(
                row.issues
                    .iter()
                    .flat_map(|issue| [Some(issue.path), issue.value].into_iter().flatten()),
            )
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

    fn request() -> Value {
        json!({
            "rubric_sha256":format!("{:x}",Sha256::digest(TABLE.as_bytes())),
            "checks":[
                {"check":"config","state":"pass","label":0,"issues":[]},
                {"check":"plugins","state":"fail","label":null,"issues":[
                    {"kind":"missing","path":1,"value":2,"reason":null}
                ]},
                {"check":"commands","state":"none","label":null,"issues":[]},
                {"check":"mcp","state":"fail","label":null,"issues":[
                    {"kind":"mcp","path":1,"value":null,"reason":null}
                ]},
            ]
        })
    }

    #[test]
    fn complete_opencode_category_uses_exact_opaque_labels() {
        let result = evaluate(request(), 3).unwrap();
        assert_eq!(
            result[0]["message"],
            "__hol_scanner_slot_0__ parsed successfully."
        );
        assert_eq!(result[0]["points"], 2);
        assert_eq!(result[1]["message"], "OpenCode plugin path issues: 1");
        assert_eq!(
            result[1]["findings"][0]["description"],
            "The plugin reference \"__hol_scanner_slot_2__\" does not exist."
        );
        assert_eq!(
            result[1]["findings"][0]["file_path"],
            "__hol_scanner_slot_1__"
        );
        assert_eq!(result[2]["applicable"], false);
        assert_eq!(result[2]["max_points"], 0);
        assert_eq!(
            result[3]["findings"][0]["title"],
            "OpenCode mcp configuration is invalid"
        );
        assert_eq!(result[3]["points"], 0);
    }

    #[test]
    fn opencode_category_rejects_unbound_or_contradictory_facts() {
        let mut cases = Vec::new();
        for (key, value) in [
            ("rubric_sha256", json!("wrong")),
            ("raw_source", json!("synthetic")),
        ] {
            let mut row = request();
            row[key] = value;
            cases.push(row);
        }
        for (index, key, value) in [
            (0, "state", json!("fail")),
            (0, "label", json!(false)),
            (1, "check", json!("mcp")),
            (
                1,
                "issues",
                json!([{"kind":"command","path":1,"value":2,"reason":null}]),
            ),
            (
                1,
                "issues",
                json!([{"kind":"private","path":1,"value":2,"reason":null}]),
            ),
            (
                1,
                "issues",
                json!([{"kind":"missing","path":1,"value":null,"reason":null}]),
            ),
            (
                1,
                "issues",
                json!([{"kind":"missing","path":1,"value":3,"reason":null}]),
            ),
            (
                1,
                "issues",
                json!([{"kind":"missing","path":1,"value":2,"reason":"other"}]),
            ),
            (2, "label", json!(2)),
        ] {
            let mut row = request();
            row["checks"][index][key] = value;
            cases.push(row);
        }
        for row in cases {
            assert!(evaluate(row, 3).is_err());
        }
        assert!(evaluate(request(), 4).is_err());
    }
}
