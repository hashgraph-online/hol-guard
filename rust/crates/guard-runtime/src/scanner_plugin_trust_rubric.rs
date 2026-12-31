//! Pure report-only plugin trust rubric. Only bounded local observation facts cross this boundary.
use std::sync::OnceLock;

use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub(crate) const COMMAND: &str = "scanner-plugin-trust-rubric";
pub(crate) const FEATURE: &str = "native-scanner-plugin-trust-rubric-v1";
const REQUEST_SCHEMA: &str = "guard.scanner-plugin-trust-rubric-request.v1";
const RESULT_SCHEMA: &str = "guard.scanner-plugin-trust-rubric-result.v1";
const RUBRIC: &str = include_str!(
    "../../../../src/codex_plugin_scanner/guard/contracts/data/trust/plugin-rubric.v1.json"
);
const SPEC: &str = include_str!(
    "../../../../src/codex_plugin_scanner/guard/contracts/data/trust/plugin-baseline.v1.json"
);
const INVALID: &str = "invalid scanner plugin trust rubric request";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rubric {
    schema: String,
    checks: Vec<(String, String)>,
    adapters: Vec<Adapter>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Adapter {
    id: String,
    applicable: Option<Applicability>,
    formula: Formula,
    rationale: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Applicability {
    Interface,
    Marketplace,
    Mcp,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Formula {
    Checks { terms: Vec<(usize, u8)> },
    Lookup { axes: Vec<Axis>, values: Vec<u8> },
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Axis {
    Category,
    Keywords,
    Author,
    Homepage,
    Repository,
}

impl Axis {
    fn size(&self) -> usize {
        match self {
            Self::Keywords => 4,
            _ => 2,
        }
    }

    fn value(&self, facts: &Facts) -> usize {
        match self {
            Self::Category => usize::from(facts.category),
            Self::Keywords => usize::from(facts.keywords),
            Self::Author => usize::from(facts.author),
            Self::Homepage => usize::from(facts.homepage),
            Self::Repository => usize::from(facts.repository),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Facts {
    checks: [u16; 23],
    interface: bool,
    marketplace: bool,
    mcp: bool,
    category: bool,
    keywords: u8,
    author: bool,
    homepage: bool,
    repository: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    rubric_sha256: String,
    spec_sha256: String,
    facts: Facts,
}

fn digest(data: &str) -> String {
    format!(
        "{:x}",
        Sha256::digest(data.replace("\r\n", "\n").as_bytes())
    )
}

fn rubric() -> Result<&'static Rubric, String> {
    static TABLE: OnceLock<Option<Rubric>> = OnceLock::new();
    TABLE
        .get_or_init(|| {
            let table: Rubric = serde_json::from_str(RUBRIC).ok()?;
            let spec: crate::mcp_trust_spec::Spec = serde_json::from_str(SPEC).ok()?;
            if table.schema != "guard.plugin-trust-rubric.v1"
                || table.checks.len() != 23
                || table.adapters.len() != 17
                || spec.adapters.len() != table.adapters.len()
            {
                return None;
            }
            for (row, definition) in table.adapters.iter().zip(&spec.adapters) {
                if row.id != definition.adapter_id
                    || row.rationale.is_empty()
                    || row.applicable.is_some()
                        != matches!(
                            definition.contribution_mode,
                            crate::mcp_trust_spec::Mode::Conditional
                        )
                {
                    return None;
                }
                match &row.formula {
                    Formula::Checks { terms } => {
                        if terms.is_empty()
                            || terms.iter().any(|(index, weight)| {
                                *index >= table.checks.len() || !(*weight > 0 && *weight <= 100)
                            })
                            || terms
                                .iter()
                                .map(|(_, weight)| u16::from(*weight))
                                .sum::<u16>()
                                != 100
                        {
                            return None;
                        }
                    }
                    Formula::Lookup { axes, values } => {
                        if axes.is_empty()
                            || axes
                                .iter()
                                .enumerate()
                                .any(|(i, axis)| axes[..i].contains(axis))
                            || values.len() != axes.iter().map(Axis::size).product::<usize>()
                            || values.iter().any(|value| *value > 100)
                        {
                            return None;
                        }
                    }
                }
            }
            Some(table)
        })
        .as_ref()
        .ok_or_else(|| "invalid bundled scanner plugin trust rubric".into())
}

fn score(row: &Adapter, facts: &Facts) -> Option<f64> {
    let applicable = match row.applicable {
        None => true,
        Some(Applicability::Interface) => facts.interface,
        Some(Applicability::Marketplace) => facts.marketplace,
        Some(Applicability::Mcp) => facts.mcp,
    };
    applicable.then(|| match &row.formula {
        Formula::Checks { terms } => terms.iter().fold(0.0, |sum, (index, weight)| {
            sum + f64::from(facts.checks[*index]) / 100.0 * (f64::from(*weight) / 100.0)
        }),
        Formula::Lookup { axes, values } => {
            let index = axes
                .iter()
                .fold(0, |index, axis| index * axis.size() + axis.value(facts));
            f64::from(values[index])
        }
    })
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > 4096 {
        return Err(INVALID.into());
    }
    let request: Request = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if request.schema != REQUEST_SCHEMA
        || request.rubric_sha256 != digest(RUBRIC)
        || request.spec_sha256 != digest(SPEC)
        || request.facts.keywords > 3
        || request.facts.checks.iter().any(|value| *value > 10000)
    {
        return Err(INVALID.into());
    }
    let scores = rubric()?
        .adapters
        .iter()
        .map(|row| score(row, &request.facts))
        .collect::<Vec<_>>();
    Ok(json!({
        "schema": RESULT_SCHEMA,
        "request_sha256": format!("{:x}", Sha256::digest(bytes)),
        "scores": scores,
    }))
}

#[cfg(test)]
#[path = "scanner_plugin_trust_rubric_tests.rs"]
mod tests;
