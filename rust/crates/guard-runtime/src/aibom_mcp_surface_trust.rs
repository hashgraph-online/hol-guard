//! Pure config-only MCP surface baseline. No target contents or invocation fields.
use crate::mcp_trust_spec::{self, Mode, Spec};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::OnceLock;

pub(crate) const FEATURE: &str = "aibom-mcp-surface-trust-claims-v1";
const WEIGHT_UNITS: u64 = 800;
const LABEL_BOUND: usize = 512; // prototype admission bound; production negotiates legacy coverage
const INVALID_FACTS: &str = "invalid_mcp_surface_facts";
const INVALID_SPEC: &str = "invalid_mcp_surface_spec";

const RUBRIC_RAW: &str = include_str!(
    "../../../../src/codex_plugin_scanner/guard/contracts/data/trust/mcp-surface-rubric.v1.json"
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SurfaceRubric {
    schema: String,
    adapters: Vec<SurfaceRow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SurfaceRow {
    id: String,
    scores: Vec<u64>,
    rationales: Vec<String>,
}

fn rubric() -> Result<&'static SurfaceRubric, &'static str> {
    static TABLE: OnceLock<Result<SurfaceRubric, &'static str>> = OnceLock::new();
    TABLE
        .get_or_init(|| {
            let table: SurfaceRubric =
                serde_json::from_str(RUBRIC_RAW).map_err(|_| INVALID_SPEC)?;
            if table.schema != "guard.mcp-surface-rubric.v1" || table.adapters.len() != 6 {
                return Err(INVALID_SPEC);
            }
            Ok(table)
        })
        .as_ref()
        .map_err(|error| *error)
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Transport {
    Undeclared,
    Other,
    Stdio,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Facts {
    label: String,
    has_command: bool,
    has_endpoint: bool,
    secure_endpoint: bool,
    transport: Transport,
}

fn exact_weight_units(weight: f64) -> Option<u64> {
    if weight == 0.0 || !(0.0..=1.0).contains(&weight) {
        return None;
    }
    let units = (weight * WEIGHT_UNITS as f64).round() as u64;
    (units > 0 && units as f64 / WEIGHT_UNITS as f64 == weight).then_some(units)
}

pub(crate) fn score(facts: &Facts) -> Result<Value, &'static str> {
    score_with_spec(facts, mcp_trust_spec::mcp_baseline())
}

fn score_with_spec(facts: &Facts, spec: &Spec) -> Result<Value, &'static str> {
    if facts.label.len() > LABEL_BOUND || (facts.secure_endpoint && !facts.has_endpoint) {
        return Err(INVALID_FACTS);
    }
    let named = !facts.label.is_empty();
    let endpoint = facts.has_command || facts.has_endpoint;
    if !named && !endpoint {
        return Ok(Value::Null);
    }
    let declared = !matches!(facts.transport, Transport::Undeclared);
    let transport = match facts.transport {
        Transport::Undeclared => 0,
        Transport::Other => 1,
        Transport::Stdio => 2,
    };
    let indices = [
        0,
        0,
        transport * 4 + usize::from(facts.has_endpoint) * 2 + usize::from(facts.secure_endpoint),
        usize::from(named),
        usize::from(endpoint),
        usize::from(declared) * 2 + usize::from(endpoint),
    ];
    let table = rubric()?;

    if spec.adapters.len() != 6 {
        return Err(INVALID_SPEC);
    }
    let mut seen = BTreeSet::new();
    let mut numerator = 0_u64;
    let mut denominator = 0_u64;
    let mut adapters = Vec::with_capacity(spec.adapters.len());
    for ((adapter, row), index) in spec.adapters.iter().zip(&table.adapters).zip(indices) {
        let id = adapter.adapter_id.as_str();
        if row.id != id
            || !seen.insert(id)
            || !matches!(&adapter.contribution_mode, Mode::Universal)
            || adapter.component_keys.len() != 1
            || adapter.component_keys[0] != "score"
            || adapter.default_component_key != adapter.component_keys[0]
        {
            return Err(INVALID_SPEC);
        }
        let component = *row.scores.get(index).ok_or(INVALID_SPEC)?;
        if component > 100 {
            return Err(INVALID_SPEC);
        }
        let rationale = row
            .rationales
            .get(if row.rationales.len() == 1 { 0 } else { index })
            .ok_or(INVALID_SPEC)?;
        let evidence = if id == "metadata.server-naming" && named {
            vec![facts.label.as_str()]
        } else {
            Vec::new()
        };
        let units = exact_weight_units(adapter.weight).ok_or(INVALID_SPEC)?;
        numerator += units * component;
        denominator += units;
        adapters.push(json!({
            "adapter_id": adapter.adapter_id,
            "label": adapter.label,
            "weight": adapter.weight,
            "contribution_mode": adapter.contribution_mode,
            "applicable": true,
            "emitted": component > 0,
            "included_in_denominator": true,
            "score": component as f64,
            "components": [{
                "key": adapter.component_keys[0],
                "score": component as f64,
                "rationale": rationale,
                "evidence": evidence,
            }],
        }));
    }
    // Six <=800 unit weights × score <=100, so intermediate products fit.
    // Positive rational half-up to hundredths; denominator is from the spec.
    let hundredths = (2 * numerator * 100 + denominator) / (2 * denominator);
    Ok(json!({
        "domain": "mcp", "label": spec.label, "spec_id": spec.spec_id,
        "spec_version": spec.version, "spec_path": spec.spec_path,
        "derived_from": spec.derived_from, "profile_id": spec.profile_id,
        "profile_version": spec.profile_version, "score": hundredths as f64 / 100.0,
        "adapters": adapters,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_surface_rubric_matches_historical_domains() {
        let vectors: Vec<Value> = serde_json::from_str(include_str!(
            "../testdata/aibom_trust_claims/mcp_surface_rubric_vectors.json"
        ))
        .unwrap();
        assert_eq!(vectors.len(), 36);
        for (index, vector) in vectors.iter().enumerate() {
            let facts: Facts = serde_json::from_value(vector["facts"].clone()).unwrap();
            assert_eq!(score(&facts).unwrap(), vector["expected"], "vector {index}");
        }
    }

    #[test]
    fn rejects_nonrepresentable_weights_and_preserves_valid_scale() {
        assert_eq!(exact_weight_units(f64::NAN), None);
        assert_eq!(exact_weight_units(f64::INFINITY), None);
        assert_eq!(exact_weight_units(f64::NEG_INFINITY), None);
        assert_eq!(exact_weight_units(0.0), None);
        assert_eq!(exact_weight_units(-0.0), None);
        assert_eq!(exact_weight_units(1.0), Some(800));
        assert_eq!(exact_weight_units(1.25), None);
        assert_eq!(exact_weight_units(0.3333), None);
        assert_eq!(exact_weight_units(0.1875), Some(150));
    }

    #[test]
    fn absent_surface_and_inconsistent_host_facts_remain_distinct() {
        let mut facts = Facts {
            label: String::new(),
            has_command: false,
            has_endpoint: false,
            secure_endpoint: false,
            transport: Transport::Other,
        };
        assert!(score(&facts).unwrap().is_null());
        facts.secure_endpoint = true;
        assert_eq!(score(&facts), Err(INVALID_FACTS));
    }
}
