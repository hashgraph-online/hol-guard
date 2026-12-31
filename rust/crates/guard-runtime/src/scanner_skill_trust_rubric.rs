//! Report-only HCS-28 skill adapter rubric over bounded local observations.
//! Raw skill content, metadata strings, paths and scanner finding text never enter here.
use crate::mcp_trust_spec::Spec;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

pub(crate) const COMMAND: &str = "scanner-skill-trust-rubric";
pub(crate) const FEATURE: &str = "native-scanner-skill-trust-rubric-v1";
const REQUEST_SCHEMA: &str = "guard.scanner-skill-trust-rubric-request.v1";
const RESULT_SCHEMA: &str = "guard.scanner-skill-trust-rubric-result.v1";
const RUBRIC: &str = include_str!(
    "../../../../src/codex_plugin_scanner/guard/contracts/data/trust/skill-rubric.v1.json"
);
const SPEC: &str = include_str!(
    "../../../../src/codex_plugin_scanner/guard/contracts/data/trust/skill-baseline.v1.json"
);
const INVALID: &str = "invalid skill trust rubric facts";
const INVALID_RUBRIC: &str = "invalid skill trust rubric";
const MAX_INPUT: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Facts {
    manifest_valid: bool,
    homepage: bool,
    repository: bool,
    commit: bool,
    description_length: f64,
    tags: u8,
    language: bool,
    upvotes: u8,
    cisco_enabled: bool,
    cisco_counts: [u8; 4],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    rubric_sha256: String,
    spec_sha256: String,
    facts: Facts,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Adapter {
    id: String,
    scores: Vec<Option<u8>>,
    rationales: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rubric {
    schema: String,
    description_thresholds: [u8; 4],
    cisco_weights: [u8; 4],
    adapters: Vec<Adapter>,
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn rubric() -> Result<&'static Rubric, &'static str> {
    static TABLE: OnceLock<Result<Rubric, &'static str>> = OnceLock::new();
    TABLE
        .get_or_init(|| {
            let table: Rubric = serde_json::from_str(RUBRIC).map_err(|_| INVALID_RUBRIC)?;
            let spec: Spec = serde_json::from_str(SPEC).map_err(|_| INVALID_RUBRIC)?;
            let lengths = [1, 1, 1, 2, 1, 4, 5, 8, 4, 108, 0, 1];
            if table.schema != "guard.skill-trust-rubric.v1"
                || table.adapters.len() != lengths.len()
                || table.adapters.len() != spec.adapters.len()
                || table.description_thresholds != [10, 30, 80, 160]
                || table.cisco_weights != [30, 12, 4, 1]
            {
                return Err(INVALID_RUBRIC);
            }
            for ((row, declared), size) in table.adapters.iter().zip(&spec.adapters).zip(lengths) {
                if row.id != declared.adapter_id
                    || row.scores.len() != size
                    || row.scores.iter().flatten().any(|&score| score > 100)
                    || !(row.rationales.len() == 1 || row.rationales.len() == size)
                    || declared.component_keys != ["score"]
                    || declared.default_component_key != "score"
                {
                    return Err(INVALID_RUBRIC);
                }
            }
            Ok(table)
        })
        .as_ref()
        .map_err(|error| *error)
}

fn scores(table: &Rubric, facts: &Facts) -> Result<Vec<Option<u8>>, &'static str> {
    let caps = [4u8, 9, 25, 100];
    if !facts.description_length.is_finite()
        || !(0.0..=160.0).contains(&facts.description_length)
        || facts.tags > 3
        || facts.upvotes > 107
        || facts
            .cisco_counts
            .iter()
            .zip(caps)
            .any(|(&count, cap)| count > cap)
        || (!facts.cisco_enabled && facts.cisco_counts != [0; 4])
    {
        return Err(INVALID);
    }
    let description = table
        .description_thresholds
        .iter()
        .filter(|&&threshold| facts.description_length >= f64::from(threshold))
        .count();
    let indices = [
        0,
        0,
        0,
        usize::from(facts.manifest_valid),
        0,
        usize::from(facts.homepage) * 2 + usize::from(facts.repository),
        description,
        usize::from(facts.tags) * 2 + usize::from(facts.language),
        usize::from(facts.repository) * 2 + usize::from(facts.commit),
        usize::from(facts.upvotes),
        0,
        0,
    ];
    let penalty: u32 = facts
        .cisco_counts
        .iter()
        .zip(table.cisco_weights)
        .map(|(&count, weight)| u32::from(count) * u32::from(weight))
        .sum();
    table
        .adapters
        .iter()
        .zip(indices)
        .map(|(row, index)| {
            if row.id == "safety.cisco-scan" {
                return Ok(facts
                    .cisco_enabled
                    .then_some(100u32.saturating_sub(penalty) as u8));
            }
            row.scores.get(index).copied().ok_or(INVALID_RUBRIC)
        })
        .collect()
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, &'static str> {
    if bytes.len() > MAX_INPUT {
        return Err(INVALID);
    }
    let request: Request = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if request.schema != REQUEST_SCHEMA
        || request.rubric_sha256 != digest(RUBRIC.as_bytes())
        || request.spec_sha256 != digest(SPEC.as_bytes())
    {
        return Err(INVALID);
    }
    Ok(json!({
        "schema": RESULT_SCHEMA,
        "request_sha256": digest(bytes),
        "scores": scores(rubric()?, &request.facts)?,
    }))
}

#[cfg(test)]
#[path = "scanner_skill_trust_rubric_tests.rs"]
mod tests;
