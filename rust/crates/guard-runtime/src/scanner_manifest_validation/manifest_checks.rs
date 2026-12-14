//! Scored Codex plugin manifest diagnostics. This module does not read files.
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value};

#[path = "metadata.rs"]
mod metadata;

const LOCATION: &str = ".codex-plugin/plugin.json";
type JsonObject = Map<String, Value>;

#[derive(Serialize)]
struct Finding {
    rule_id: String,
    severity: &'static str,
    category: &'static str,
    title: String,
    description: String,
    remediation: String,
    file_path: &'static str,
    line_number: Option<u32>,
    source: &'static str,
}

fn finding(
    rule_id: impl Into<String>,
    title: impl Into<String>,
    description: impl Into<String>,
    remediation: impl Into<String>,
    severity: &'static str,
) -> Finding {
    Finding {
        rule_id: rule_id.into(),
        severity,
        category: "manifest-validation",
        title: title.into(),
        description: description.into(),
        remediation: remediation.into(),
        file_path: LOCATION,
        line_number: None,
        source: "native",
    }
}

#[derive(Serialize)]
pub struct Check {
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
        Self {
            name,
            passed: findings.is_empty(),
            points: if findings.is_empty() { max_points } else { 0 },
            max_points,
            message: message.into(),
            findings,
            applicable: true,
            completed: true,
        }
    }
    fn unreadable(name: &'static str, points: u8) -> Self {
        Self {
            passed: false,
            points: 0,
            ..Self::new(name, points, "Cannot parse plugin.json", vec![])
        }
    }
    fn no_interface(name: &'static str) -> Self {
        Self {
            applicable: false,
            ..Self::new(
                name,
                0,
                "No interface metadata declared, check not applicable.",
                vec![],
            )
        }
    }
}

pub struct ManifestSnapshot<'a> {
    pub exists: bool,
    pub valid_json: bool,
    pub object: Option<&'a JsonObject>,
    // Legacy output uses Python str() even for a wrong field type. Pass the
    // rendered values without delegating the pass/fail predicate to Python.
    pub rendered_name: &'a str,
    pub rendered_version: &'a str,
    pub decimal_version: &'a str,
}

static SEMVER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9]+\.[0-9]+\.[0-9]+\z").unwrap());
static KEBAB: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z0-9]+(-[a-z0-9]+)*\z").unwrap());

fn python_line(value: &str) -> &str {
    value.strip_suffix('\n').unwrap_or(value)
}

fn required(object: Option<&JsonObject>) -> Check {
    const NAME: &str = "Required fields present";
    let Some(object) = object else {
        return Check::new(
            NAME,
            5,
            "Cannot parse plugin.json",
            vec![finding(
                "PLUGIN_JSON_REQUIRED_FIELDS_UNCHECKED",
                "Required fields could not be validated",
                "Required manifest fields cannot be validated until plugin.json parses cleanly.",
                "Fix the manifest format and include name, version, and description.",
                "medium",
            )],
        );
    };
    let missing: Vec<_> = ["name", "version", "description"]
        .into_iter()
        .filter(|field| {
            !object
                .get(*field)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
        })
        .collect();
    if missing.is_empty() {
        return Check::new(
            NAME,
            5,
            "All required fields (name, version, description) are present.",
            vec![],
        );
    }
    Check::new(
        NAME,
        5,
        format!("Missing required fields: {}", missing.join(", ")),
        missing
            .into_iter()
            .map(|field| {
                finding(
                    format!("PLUGIN_JSON_MISSING_{}", field.to_ascii_uppercase()),
                    format!(r#"Manifest field "{field}" is missing"#),
                    format!(r#"The manifest does not define a valid string for "{field}"."#),
                    format!(r#"Add a non-empty string value for "{field}" in plugin.json."#),
                    "medium",
                )
            })
            .collect(),
    )
}

fn version(object: Option<&JsonObject>, s: &str, decimal: &str) -> Check {
    const NAME: &str = "Version follows semver";
    if object.is_none() {
        return Check::unreadable(NAME, 3);
    }
    if SEMVER.is_match(python_line(decimal)) {
        return Check::new(NAME, 3, format!(r#"Version "{s}" follows semver."#), vec![]);
    }
    Check::new(
        NAME,
        3,
        format!(r#"Version "{s}" does not follow semver (expected X.Y.Z)."#),
        vec![finding(
            "PLUGIN_JSON_BAD_SEMVER",
            "Manifest version is not semver",
            format!(r#"The version "{s}" does not match the documented semver format."#),
            "Use a version like 1.2.3 in plugin.json.",
            "low",
        )],
    )
}

fn package_name(object: Option<&JsonObject>, s: &str) -> Check {
    const NAME: &str = "Name is kebab-case";
    if object.is_none() {
        return Check::unreadable(NAME, 2);
    }
    if KEBAB.is_match(python_line(s)) {
        return Check::new(NAME, 2, format!(r#"Name "{s}" is kebab-case."#), vec![]);
    }
    Check::new(
        NAME,
        2,
        format!(r#"Name "{s}" should be kebab-case."#),
        vec![finding(
            "PLUGIN_JSON_BAD_NAME",
            "Manifest name is not kebab-case",
            format!(r#"The plugin name "{s}" does not follow the recommended kebab-case style."#),
            "Rename the plugin to use lowercase words separated by hyphens.",
            "low",
        )],
    )
}

pub fn evaluate(
    snapshot: ManifestSnapshot<'_>,
    path_fact: impl Fn(&str, bool) -> bool,
) -> [Check; 9] {
    let exists = if snapshot.exists {
        Check::new("plugin.json exists", 4, "plugin.json found", vec![])
    } else {
        Check::new(
            "plugin.json exists",
            4,
            "plugin.json not found at .codex-plugin/plugin.json",
            vec![finding(
                "PLUGIN_JSON_MISSING",
                "plugin.json is missing",
                "Codex plugins must declare .codex-plugin/plugin.json.",
                "Add .codex-plugin/plugin.json with the documented plugin fields.",
                "medium",
            )],
        )
    };
    let syntax = if snapshot.valid_json {
        Check::new("Valid JSON", 4, "plugin.json is valid JSON", vec![])
    } else {
        Check::new(
            "Valid JSON",
            4,
            "plugin.json is not valid JSON",
            vec![finding(
                "PLUGIN_JSON_INVALID",
                "plugin.json is invalid JSON",
                "The plugin manifest could not be parsed.",
                "Fix the JSON syntax in .codex-plugin/plugin.json.",
                "medium",
            )],
        )
    };
    let object = snapshot.object;
    [
        exists,
        syntax,
        required(object),
        version(object, snapshot.rendered_version, snapshot.decimal_version),
        package_name(object, snapshot.rendered_name),
        metadata::recommended(object),
        metadata::interface_metadata(object),
        metadata::interface_assets(object, &path_fact),
        metadata::declared_paths(object, &path_fact),
    ]
}
