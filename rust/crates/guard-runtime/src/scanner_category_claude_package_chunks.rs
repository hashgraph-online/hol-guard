//! Bounded slices of the three unbounded per-package observations.
use super::{checks, validate, Check, Input, StringShape, INVALID};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Section {
    Marketplace,
    Paths,
    Components,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Slice {
    section: Section,
    offset: usize,
    input: Input,
}
pub(crate) fn package_chunk(value: Value, slots: usize) -> Result<Value, &'static str> {
    let slice: Slice = serde_json::from_value(value).map_err(|_| INVALID)?;
    if slice.input.shared || !validate(&slice.input, slots, 1, 520) {
        return Err(INVALID);
    }
    let package = &slice.input.packages[0];
    let (index, samples) = match slice.section {
        Section::Marketplace => {
            let size = package.plugins_strict.0.as_ref().map_or(0, Vec::len);
            if !package.marketplace
                || slice.offset.checked_add(size).is_none()
                || (slice.offset != 0 && package.root_strict_present)
            {
                return Err(INVALID);
            }
            (2, Vec::new())
        }
        Section::Paths => {
            if slice.offset.checked_add(package.paths.len()).is_none() {
                return Err(INVALID);
            }
            (
                3,
                package
                    .paths
                    .iter()
                    .filter(|p| p.shape == StringShape::Other)
                    .take(3)
                    .map(|p| p.field.as_str())
                    .collect(),
            )
        }
        Section::Components => {
            if package.components.0.is_none() {
                return Err(INVALID);
            }
            (4, Vec::new())
        }
    };
    let rows = checks::package_at(
        package,
        if matches!(slice.section, Section::Marketplace) {
            slice.offset
        } else {
            0
        },
    );
    let mut row = serde_json::to_value(&rows[index]).map_err(|_| INVALID)?;
    row["sample"] = json!(samples);
    row["offset"] = json!(slice.offset);
    Ok(row)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Summary {
    section: Section,
    findings: usize,
    completed: bool,
    sample: Vec<String>,
    plugins_present: bool,
}
pub(crate) fn package_summary(value: Value) -> Result<Value, &'static str> {
    let s: Summary = serde_json::from_value(value).map_err(|_| INVALID)?;
    let (name, max, message) = match s.section {
        Section::Marketplace => {
            if !s.sample.is_empty() || !s.completed || (!s.plugins_present && s.findings == 0) {
                return Err(INVALID);
            }
            (
                "Claude marketplace structure",
                4,
                if !s.plugins_present {
                    r#"Claude marketplace must include a "plugins" array."#
                } else if s.findings == 0 {
                    "Claude marketplace shape is valid."
                } else {
                    r#"Claude marketplace "strict" must be a per-plugin boolean when present."#
                }
                .to_owned(),
            )
        }
        Section::Paths => {
            if !s.completed
                || s.sample.len() != s.findings.min(3)
                || s.sample
                    .iter()
                    .any(|p| !matches!(p.as_str(), "path" | "pluginPath" | "directory"))
            {
                return Err(INVALID);
            }
            (
                "Claude custom paths are relative",
                4,
                if s.findings == 0 {
                    "Claude custom paths use ./ relative form.".to_owned()
                } else {
                    format!("Non-relative Claude paths found: {}", s.sample.join(", "))
                },
            )
        }
        Section::Components => {
            if !s.sample.is_empty() || (!s.completed && s.findings == 0) {
                return Err(INVALID);
            }
            (
                "Claude hooks and skills are parseable",
                5,
                if s.findings == 0 {
                    "Claude hooks and skills passed parse checks.".to_owned()
                } else {
                    format!("Claude hooks/skills issues detected: {}", s.findings)
                },
            )
        }
    };
    let mut row = Check::new(name, max, message, Vec::new());
    row.passed = s.findings == 0;
    row.points = if row.passed { max } else { 0 };
    row.completed = s.completed;
    serde_json::to_value(row).map_err(|_| INVALID)
}
