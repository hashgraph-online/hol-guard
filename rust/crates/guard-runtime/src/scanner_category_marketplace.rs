//! Pure ordered Marketplace score projection; local path observations remain in Python.
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use super::slot;

const INVALID: &str = "invalid marketplace category facts";
const MAX_ROWS: usize = 4096;

const JSON_CHECK: &str = "marketplace.json valid";
const POLICY_CHECK: &str = "Policy fields present";
const SOURCE_CHECK: &str = "Marketplace sources are safe";
const NOT_APPLICABLE: &str = "No marketplace.json found, check not applicable";

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum JsonObservation {
    Absent,
    InvalidJson,
    InvalidValue,
    Present {
        name_valid: bool,
        #[serde(deserialize_with = "required_option")]
        plugins: Option<Vec<JsonRow>>,
    },
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum JsonRow {
    NotObject,
    Object {
        source: SourceShape,
        policy_present: bool,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum SourceShape {
    NotObject,
    Invalid,
    Valid,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum PolicyObservation {
    Absent,
    InvalidJson,
    Present { plugins: Vec<PolicyRow> },
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum PolicyRow {
    NotObject,
    Object {
        installation: bool,
        authentication: bool,
        category: bool,
    },
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum SourcesObservation {
    Absent,
    Present { issues: Vec<Option<SourceIssue>> },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum SourceIssue {
    InvalidEntry,
    MissingSource,
    UnsafeSource,
    MissingPath,
    NotDotRelative,
    EscapesRoot,
}

impl SourceIssue {
    fn message(&self) -> &'static str {
        match self {
            Self::InvalidEntry => "invalid-entry",
            Self::MissingSource => "missing \"source.source\"",
            Self::UnsafeSource => "\"source.source\" is unsafe",
            Self::MissingPath => "missing \"source.path\"",
            Self::NotDotRelative => "\"source.path\" must start with \"./\"",
            Self::EscapesRoot => "\"source.path\" escapes the repository root",
        }
    }
}

fn required_option<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    Option::deserialize(deserializer)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    locations: [Option<usize>; 3],
    #[serde(deserialize_with = "required_option")]
    error: Option<usize>,
    json: JsonObservation,
    policy: PolicyObservation,
    sources: SourcesObservation,
}

struct Finding {
    rule_id: &'static str,
    severity: &'static str,
    title: &'static str,
    // None means the original, locally retained ValueError message; it is never sent.
    description: Option<String>,
    remediation: &'static str,
}

struct Check {
    name: &'static str,
    passed: bool,
    points: u8,
    max_points: u8,
    applicable: bool,
    // None is only valid for the original local ValueError message.
    message: Option<String>,
    findings: Vec<Finding>,
}

fn finding(
    rule_id: &'static str,
    severity: &'static str,
    title: &'static str,
    description: impl Into<String>,
    remediation: &'static str,
) -> Finding {
    Finding {
        rule_id,
        severity,
        title,
        description: Some(description.into()),
        remediation,
    }
}

fn not_applicable(name: &'static str) -> Check {
    Check {
        name,
        passed: true,
        points: 0,
        max_points: 0,
        applicable: false,
        message: Some(NOT_APPLICABLE.into()),
        findings: vec![],
    }
}

fn passed(name: &'static str, message: &'static str) -> Check {
    Check {
        name,
        passed: true,
        points: 5,
        max_points: 5,
        applicable: true,
        message: Some(message.into()),
        findings: vec![],
    }
}

fn failed(name: &'static str, message: impl Into<String>, findings: Vec<Finding>) -> Check {
    Check {
        name,
        passed: false,
        points: 0,
        max_points: 5,
        applicable: true,
        message: Some(message.into()),
        findings,
    }
}

fn json_check(offset: usize, observation: JsonObservation) -> Check {
    let (name_valid, plugins) = match observation {
        JsonObservation::Absent => return not_applicable(JSON_CHECK),
        JsonObservation::InvalidJson => {
            return failed(
                JSON_CHECK,
                "marketplace.json is not valid JSON",
                vec![finding(
                    "MARKETPLACE_JSON_INVALID",
                    "medium",
                    "marketplace.json is invalid JSON",
                    "The marketplace manifest could not be parsed.",
                    "Fix the JSON syntax in marketplace.json.",
                )],
            );
        }
        JsonObservation::InvalidValue => {
            return Check {
                name: JSON_CHECK,
                passed: false,
                points: 0,
                max_points: 5,
                applicable: true,
                message: None,
                findings: vec![Finding {
                    rule_id: "MARKETPLACE_JSON_INVALID",
                    severity: "medium",
                    title: "Marketplace manifest is invalid",
                    description: None,
                    remediation:
                        "Ensure marketplace.json is a valid JSON object within the repository root.",
                }],
            };
        }
        JsonObservation::Present {
            name_valid,
            plugins,
        } => (name_valid, plugins),
    };
    if !name_valid {
        return failed(
            JSON_CHECK,
            "marketplace.json missing \"name\" field",
            vec![finding(
                "MARKETPLACE_NAME_MISSING",
                "low",
                "marketplace.json is missing \"name\"",
                "The marketplace manifest must define a \"name\" field.",
                "Add a string \"name\" field to marketplace.json.",
            )],
        );
    }
    let Some(plugins) = plugins else {
        return failed(
            JSON_CHECK,
            "marketplace.json missing \"plugins\" array",
            vec![finding(
                "MARKETPLACE_PLUGINS_MISSING",
                "medium",
                "marketplace.json is missing the \"plugins\" array",
                "The marketplace manifest must declare its plugin list in a \"plugins\" array.",
                "Add a \"plugins\" array to marketplace.json.",
            )],
        );
    };
    for (index, row) in plugins.into_iter().enumerate() {
        let index = offset + index;
        let JsonRow::Object {
            source,
            policy_present,
        } = row
        else {
            return failed(
                JSON_CHECK,
                format!("marketplace.json plugin[{index}] must be an object"),
                vec![finding(
                    "MARKETPLACE_ENTRY_INVALID",
                    "medium",
                    "Marketplace plugin entry is invalid",
                    format!("plugin[{index}] in marketplace.json must be an object."),
                    "Ensure all entries in the plugins array are objects.",
                )],
            );
        };
        match source {
            SourceShape::NotObject => {
                return failed(
                    JSON_CHECK,
                    format!("marketplace.json plugin[{index}] missing \"source\" object"),
                    vec![finding(
                        "MARKETPLACE_SOURCE_MISSING",
                        "medium",
                        "Marketplace plugin source is missing",
                        format!(
                            "plugin[{index}] in marketplace.json is missing a \"source\" object."
                        ),
                        "Add a \"source\" object with \"source\" and \"path\" fields for each marketplace entry.",
                    )],
                );
            }
            SourceShape::Invalid => {
                return failed(
                    JSON_CHECK,
                    format!(
                        "marketplace.json plugin[{index}] must declare source.source=\"local\" and source.path"
                    ),
                    vec![finding(
                        "MARKETPLACE_SOURCE_INVALID",
                        "medium",
                        "Marketplace source shape is invalid",
                        format!(
                            "plugin[{index}] in marketplace.json must declare \"source\": {{\"source\": \"local\", \"path\": \"./plugins/...\"}}"
                        ),
                        "Use the official repo marketplace shape with a local source object.",
                    )],
                );
            }
            SourceShape::Valid => {}
        }
        if !policy_present {
            return failed(
                JSON_CHECK,
                format!("marketplace.json plugin[{index}] missing \"policy\" field"),
                vec![finding(
                    "MARKETPLACE_POLICY_MISSING",
                    "medium",
                    "Marketplace policy is missing",
                    format!("plugin[{index}] in marketplace.json is missing a \"policy\" object."),
                    "Add a \"policy\" object for each marketplace entry.",
                )],
            );
        }
    }
    passed(JSON_CHECK, "marketplace.json is valid")
}

fn policy_check(offset: usize, observation: PolicyObservation) -> Check {
    let plugins = match observation {
        PolicyObservation::Absent => return not_applicable(POLICY_CHECK),
        PolicyObservation::InvalidJson => {
            return passed(
                POLICY_CHECK,
                "Cannot parse marketplace.json, skipping check",
            );
        }
        PolicyObservation::Present { plugins } => plugins,
    };
    if plugins.is_empty() {
        return passed(
            POLICY_CHECK,
            "No plugins in marketplace.json, nothing to check",
        );
    }
    let mut issues = Vec::new();
    for (index, row) in plugins.into_iter().enumerate() {
        let index = offset + index;
        let PolicyRow::Object {
            installation,
            authentication,
            category,
        } = row
        else {
            issues.push(format!("plugin[{index}]: not an object"));
            continue;
        };
        for (present, label) in [
            (installation, "policy.installation"),
            (authentication, "policy.authentication"),
            (category, "category"),
        ] {
            if !present {
                issues.push(format!("plugin[{index}]: missing {label}"));
            }
        }
    }
    if issues.is_empty() {
        return passed(POLICY_CHECK, "All plugins have required policy fields");
    }
    failed(POLICY_CHECK, format!("Policy issues: {}", issues.iter().take(3).cloned().collect::<Vec<_>>().join(", ")),
        issues.into_iter().map(|issue| finding("MARKETPLACE_POLICY_FIELDS_MISSING", "medium",
            "Marketplace policy fields are incomplete", issue,
            "Add policy.installation, policy.authentication, and category for each marketplace entry.")).collect())
}

fn sources_check(offset: usize, observation: SourcesObservation) -> Check {
    let SourcesObservation::Present { issues } = observation else {
        return not_applicable(SOURCE_CHECK);
    };
    let unsafe_entries: Vec<String> = issues
        .into_iter()
        .enumerate()
        .filter_map(|(index, issue)| {
            issue.map(|item| format!("plugin[{}]={}", offset + index, item.message()))
        })
        .collect();
    if unsafe_entries.is_empty() {
        return passed(
            SOURCE_CHECK,
            "Marketplace sources are relative-safe local paths.",
        );
    }
    failed(SOURCE_CHECK, format!("Unsafe marketplace sources detected: {}", unsafe_entries.join(", ")),
        unsafe_entries.into_iter().map(|entry| finding("MARKETPLACE_UNSAFE_SOURCE", "medium",
            "Marketplace source escapes the plugin directory",
            format!("The marketplace source \"{entry}\" is absolute or resolves outside the plugin directory."),
            "Use relative in-repo paths that stay within the plugin directory.")).collect())
}

pub(super) fn evaluate(facts: Value, slot_count: usize) -> Result<Value, &'static str> {
    evaluate_bounded(facts, slot_count, MAX_ROWS)
}
pub(super) fn evaluate_bounded(
    facts: Value,
    slot_count: usize,
    max_rows: usize,
) -> Result<Value, &'static str> {
    let request: Request = serde_json::from_value(facts).map_err(|_| INVALID)?;
    let json_location_required = !matches!(&request.json, JsonObservation::Absent);
    let error_required = matches!(&request.json, JsonObservation::InvalidValue);
    let json_rows = match &request.json {
        JsonObservation::Present {
            plugins: Some(rows),
            ..
        } => rows.len(),
        _ => 0,
    };
    let policy_rows = match &request.policy {
        PolicyObservation::Present { plugins } => plugins.len(),
        _ => 0,
    };
    let source_rows = match &request.sources {
        SourcesObservation::Present { issues } => issues.len(),
        _ => 0,
    };
    if [json_rows, policy_rows, source_rows]
        .into_iter()
        .any(|n| n > max_rows)
    {
        return Err(INVALID);
    }
    let checks = [
        json_check(0, request.json),
        policy_check(0, request.policy),
        sources_check(0, request.sources),
    ];
    // Every slot must be consumed exactly once in the caller's observed order:
    // JSON label (even for a passing present manifest), policy/source labels
    // only if findings exist, then the locally kept error message.
    let locations_required = [
        json_location_required,
        !checks[1].findings.is_empty(),
        !checks[2].findings.is_empty(),
    ];
    let mut next_slot = 0;
    for (required, location) in locations_required.into_iter().zip(request.locations) {
        if required {
            if location != Some(next_slot) {
                return Err(INVALID);
            }
            next_slot += 1;
        } else if location.is_some() {
            return Err(INVALID);
        }
    }
    if error_required {
        if request.error != Some(next_slot) {
            return Err(INVALID);
        }
        next_slot += 1;
    } else if request.error.is_some() {
        return Err(INVALID);
    }
    if next_slot != slot_count {
        return Err(INVALID);
    }
    Ok(Value::Array(
        checks
            .into_iter()
            .enumerate()
            .map(|(index, check)| render(check, request.locations[index], request.error))
            .collect::<Result<_, _>>()?,
    ))
}

fn render(
    check: Check,
    location: Option<usize>,
    error: Option<usize>,
) -> Result<Value, &'static str> {
    let error = error.map(slot);
    let message = check.message.or_else(|| error.clone()).ok_or(INVALID)?;
    let mut findings = Vec::with_capacity(check.findings.len());
    for item in check.findings {
        let location = location.ok_or(INVALID)?;
        findings.push(serde_json::json!({
            "rule_id":item.rule_id,"severity":item.severity,"title":item.title,"category":"marketplace",
            "description":item.description.or_else(||error.clone()).ok_or(INVALID)?,
            "remediation":item.remediation,"file_path":slot(location),"line_number":null,"source":"native",
        }));
    }
    Ok(serde_json::json!({
        "name":check.name,"passed":check.passed,"points":check.points,"max_points":check.max_points,
        "applicable":check.applicable,"message":message,"findings":findings,"completed":true,
    }))
}

#[path = "scanner_category_marketplace_chunks.rs"]
mod chunks;
pub(super) use chunks::{chunk, summary};

#[cfg(test)]
#[path = "scanner_category_marketplace_tests.rs"]
mod tests;
