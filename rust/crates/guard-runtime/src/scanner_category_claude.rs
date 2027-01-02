//! The complete Claude scanner category over caller-observed finite facts.
//! No path, manifest value, hook command or skill text enters this evaluator.
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use super::slot;

const INVALID: &str = "invalid Claude category facts";
const MAX_PACKAGES: usize = 32;
const MAX_FACTS: usize = 512;

// A present null is a legitimate observation; an absent key is not.
// The non-Option field type and explicit deserializer preserve that distinction.
struct RequiredNullable<T>(Option<T>);

fn required_nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<RequiredNullable<T>, D::Error> {
    Option::deserialize(deserializer).map(RequiredNullable)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    shared: bool,
    packages: Vec<Package>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Package {
    manifest_location: usize,
    marketplace_location: usize,
    marketplace: bool,
    exists: bool,
    name_nonempty_text: bool,
    version_shape: VersionShape,
    #[serde(deserialize_with = "required_nullable")]
    entry_suffix: RequiredNullable<u32>,
    #[serde(deserialize_with = "required_nullable")]
    entry: RequiredNullable<Entry>,
    root_strict_present: bool,
    #[serde(deserialize_with = "required_nullable")]
    plugins_strict: RequiredNullable<Vec<StrictShape>>,
    paths: Vec<PathShape>,
    #[serde(deserialize_with = "required_nullable")]
    components: RequiredNullable<Components>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum VersionShape {
    Absent,
    Text,
    Other,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum StrictShape {
    Absent,
    Bool,
    Other,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    index: u32,
    location: usize,
    #[serde(deserialize_with = "required_nullable")]
    conflicts: RequiredNullable<usize>,
    hooks_invalid: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathShape {
    field: PathField,
    shape: StringShape,
}

#[derive(Deserialize)]
enum PathField {
    #[serde(rename = "path")]
    Path,
    #[serde(rename = "pluginPath")]
    PluginPath,
    #[serde(rename = "directory")]
    Directory,
}

impl PathField {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::PluginPath => "pluginPath",
            Self::Directory => "directory",
        }
    }
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum StringShape {
    Empty,
    Relative,
    Other,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Components {
    default_unchecked: bool,
    default_location: usize,
    hooks: Vec<Hook>,
    skills: Vec<Skill>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hook {
    location: usize,
    shape: HookShape,
    events: usize,
    arrays: usize,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum HookShape {
    Unreadable,
    InvalidJson,
    NonObject,
    NoEventObject,
    EventObject,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Skill {
    location: usize,
    read: bool,
    opening: bool,
    closing: bool,
    name: bool,
    description: bool,
}

#[derive(Clone, Serialize, PartialEq, Eq, Hash)]
struct Finding {
    rule_id: &'static str,
    severity: &'static str,
    category: &'static str,
    title: &'static str,
    description: String,
    remediation: &'static str,
    file_path: String,
    line_number: Option<u32>,
    source: &'static str,
}

fn finding(
    rule_id: &'static str,
    title: &'static str,
    description: impl Into<String>,
    remediation: &'static str,
    location: usize,
    severity: &'static str,
) -> Finding {
    Finding {
        rule_id,
        severity,
        category: "claude",
        title,
        description: description.into(),
        remediation,
        file_path: slot(location),
        line_number: None,
        source: "native",
    }
}

#[derive(Clone, Serialize)]
struct Check {
    name: &'static str,
    passed: bool,
    points: u8,
    max_points: u8,
    message: String,
    findings: Vec<Finding>,
    applicable: bool,
    completed: bool,
}

impl Check {
    fn new(
        name: &'static str,
        max_points: u8,
        message: impl Into<String>,
        findings: Vec<Finding>,
    ) -> Self {
        let passed = findings.is_empty();
        Self {
            name,
            passed,
            points: if passed { max_points } else { 0 },
            max_points,
            message: message.into(),
            findings,
            applicable: true,
            completed: true,
        }
    }
}

#[path = "scanner_category_claude_checks.rs"]
mod checks;

fn validate(input: &Input, slot_count: usize, max_packages: usize, max_facts: usize) -> bool {
    if input.packages.is_empty()
        || input.packages.len() > max_packages
        || (!input.shared && input.packages.len() != 1)
    {
        return false;
    }
    let first = &input.packages[0];
    let mut facts = 0;
    for p in &input.packages {
        if p.marketplace != first.marketplace
            || p.components.0.is_some() != first.components.0.is_some()
            || p.manifest_location >= slot_count
            || p.marketplace_location >= slot_count
            || (p.marketplace && (p.entry.0.is_some() || p.components.0.is_some()))
            || (!p.marketplace && (p.root_strict_present || p.plugins_strict.0.is_some()))
        {
            return false;
        }
        facts += 6 + p.paths.len() + p.plugins_strict.0.as_ref().map_or(0, Vec::len);
        if let Some(entry) = &p.entry.0 {
            if entry.location >= slot_count
                || entry.conflicts.0.is_some_and(|index| index >= slot_count)
            {
                return false;
            }
        }
        if let Some(c) = &p.components.0 {
            facts += 1 + c.hooks.len() + c.skills.len();
            if c.default_location >= slot_count
                || c.hooks.iter().any(|h| {
                    h.location >= slot_count
                        || h.arrays > h.events
                        || (h.shape != HookShape::EventObject && h.events != 0)
                })
                || c.skills.iter().any(|s| {
                    s.location >= slot_count
                        || (!s.read && s.opening)
                        || (!s.opening && s.closing)
                        || (!s.closing && (s.name || s.description))
                })
            {
                return false;
            }
        }
        if facts > max_facts {
            return false;
        }
    }
    true
}

pub(crate) fn evaluate(facts: Value, slot_count: usize) -> Result<Value, &'static str> {
    evaluate_bounded(facts, slot_count, MAX_PACKAGES, MAX_FACTS)
}
pub(crate) fn evaluate_bounded(
    facts: Value,
    slot_count: usize,
    max_packages: usize,
    max_facts: usize,
) -> Result<Value, &'static str> {
    let input: Input = serde_json::from_value(facts).map_err(|_| INVALID)?;
    if !validate(&input, slot_count, max_packages, max_facts) {
        return Err(INVALID);
    }
    let categories: Vec<_> = input.packages.iter().map(checks::package).collect();
    let result = if input.shared {
        aggregate(&categories)?
            .into_iter()
            .map(|(check, _)| check)
            .collect()
    } else {
        categories.into_iter().next().ok_or(INVALID)?
    };
    serde_json::to_value(result).map_err(|_| INVALID)
}

fn aggregate(categories: &[Vec<Check>]) -> Result<Vec<(Check, usize)>, &'static str> {
    let mut result = Vec::new();
    for index in 0..categories[0].len() {
        let checks = categories.iter().map(|checks| &checks[index]);
        let failures = checks.clone().filter(|check| !check.passed).count();
        let mut worst = (*checks
            .clone()
            .min_by_key(|check| (check.points, check.passed, !check.applicable))
            .ok_or(INVALID)?)
        .clone();
        worst.passed = failures == 0;
        worst.completed = checks.clone().all(|check| check.completed);
        if failures != 0 {
            worst.message = format!(
                "{failures} of {} Claude plugin entries failed.",
                categories.len()
            );
        }
        worst.findings.clear();
        let mut seen = std::collections::HashSet::new();
        for check in checks {
            for finding in &check.findings {
                if seen.insert(finding) {
                    worst.findings.push(finding.clone());
                }
            }
        }
        result.push((worst, failures));
    }
    Ok(result)
}

#[path = "scanner_category_claude_chunks.rs"]
mod chunks;
pub(crate) use chunks::{shared_chunk, shared_summary};
#[path = "scanner_category_claude_package_chunks.rs"]
mod package_chunks;
pub(crate) use package_chunks::{package_chunk, package_summary};

#[cfg(test)]
#[path = "scanner_category_claude_tests.rs"]
mod tests;
