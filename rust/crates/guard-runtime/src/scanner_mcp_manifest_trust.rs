//! Report-only MCP manifest trust projection on finite local facts.
use crate::mcp_trust_spec::{Mode, Spec};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

pub(crate) const COMMAND: &str = "scanner-mcp-manifest-trust";
pub(crate) const FEATURE: &str = "native-scanner-mcp-manifest-trust-v1";
pub(crate) const INVENTORY_FEATURE: &str = "aibom-mcp-manifest-trust-claims-v1";
const REQUEST: &str = "guard.scanner-mcp-manifest-trust-request.v1";
const RESULT: &str = "guard.scanner-mcp-manifest-trust-result.v1";
const RUBRIC: &str = include_str!(
    "../../../../src/codex_plugin_scanner/guard/contracts/data/trust/mcp-manifest-rubric.v1.json"
);
const SPEC: &str = include_str!(
    "../../../../src/codex_plugin_scanner/guard/contracts/data/trust/mcp-baseline.v1.json"
);
const INVALID: &str = "invalid MCP manifest trust rubric request";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Facts {
    parse_valid: bool,
    execution_score: u16,
    transport_score: u16,
    named: bool,
    endpoint: bool,
    shape: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    rubric_sha256: String,
    spec_sha256: String,
    facts: Facts,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Fact {
    ParseValid,
    ExecutionScore,
    TransportScore,
    Named,
    Endpoint,
    Shape,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    id: String,
    fact: Fact,
    rationales: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rubric {
    schema: String,
    adapters: Vec<Row>,
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn rubric() -> Result<&'static Rubric, &'static str> {
    static TABLE: OnceLock<Result<Rubric, &'static str>> = OnceLock::new();
    TABLE
        .get_or_init(|| {
            let rubric: Rubric = serde_json::from_str(RUBRIC).map_err(|_| INVALID)?;
            let spec: Spec = serde_json::from_str(SPEC).map_err(|_| INVALID)?;
            let order = [
                Fact::ParseValid,
                Fact::ExecutionScore,
                Fact::TransportScore,
                Fact::Named,
                Fact::Endpoint,
                Fact::Shape,
            ];
            if rubric.schema != "guard.mcp-manifest-rubric.v1"
                || rubric.adapters.len() != order.len()
                || rubric.adapters.len() != spec.adapters.len()
            {
                return Err(INVALID);
            }
            for ((row, adapter), fact) in rubric.adapters.iter().zip(&spec.adapters).zip(order) {
                let expected_rationales =
                    if matches!(fact, Fact::ExecutionScore | Fact::TransportScore) {
                        1
                    } else {
                        2
                    };
                if row.id != adapter.adapter_id
                    || row.fact != fact
                    || row.rationales.len() != expected_rationales
                    || !matches!(adapter.contribution_mode, Mode::Universal)
                    || adapter.component_keys != ["score"]
                    || adapter.default_component_key != "score"
                {
                    return Err(INVALID);
                }
            }
            Ok(rubric)
        })
        .as_ref()
        .map_err(|error| *error)
}

fn score(fact: Fact, facts: &Facts) -> Option<u16> {
    let yes = |value: bool| value.then_some(10_000);
    match fact {
        Fact::ParseValid => yes(facts.parse_valid),
        Fact::ExecutionScore => Some(facts.execution_score),
        Fact::TransportScore => Some(facts.transport_score),
        Fact::Named => yes(facts.named),
        Fact::Endpoint => yes(facts.endpoint),
        Fact::Shape => yes(facts.shape),
    }
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > 4096 {
        return Err(INVALID.into());
    }
    let request: Request = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    let facts = &request.facts;
    if request.schema != REQUEST
        || request.rubric_sha256 != digest(RUBRIC.as_bytes())
        || request.spec_sha256 != digest(SPEC.as_bytes())
        || facts.execution_score > 10_000
        || facts.transport_score > 10_000
        || (facts.endpoint && !facts.named)
        || (!facts.parse_valid && (facts.named || facts.shape))
    {
        return Err(INVALID.into());
    }
    let scores: Vec<_> = rubric()?
        .adapters
        .iter()
        .map(|row| score(row.fact, facts))
        .collect();
    Ok(json!({"schema": RESULT, "request_sha256": digest(bytes), "scores": scores}))
}

// Inventory has no scanner-category checks at this point. The native owner
// receives only these four booleans, never a manifest value, command or URL.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InventoryFacts {
    parse_valid: bool,
    named: bool,
    endpoint: bool,
    shape: bool,
}

pub(crate) fn inventory_domain(value: &Value) -> Result<Value, &'static str> {
    let facts: InventoryFacts = serde_json::from_value(value.clone()).map_err(|_| INVALID)?;
    if (facts.endpoint && !facts.named) || (!facts.parse_valid && (facts.named || facts.shape)) {
        return Err(INVALID);
    }
    let facts = Facts {
        parse_valid: facts.parse_valid,
        execution_score: 0,
        transport_score: 0,
        named: facts.named,
        endpoint: facts.endpoint,
        shape: facts.shape,
    };
    let spec = crate::mcp_trust_spec::mcp_baseline();
    let mut numerator = 0_u64;
    let mut denominator = 0_u64;
    let mut adapters = Vec::with_capacity(spec.adapters.len());
    for (row, adapter) in rubric()?.adapters.iter().zip(&spec.adapters) {
        // All six universal adapters retain their denominator, including
        // the two scanner checks that emit a zero when no checks were run.
        let units = (adapter.weight * 800.0).round() as u64;
        if units == 0 || units > 800 || units as f64 / 800.0 != adapter.weight {
            return Err(INVALID);
        }
        let observed = score(row.fact, &facts);
        let points = u64::from(observed.unwrap_or_default());
        let index = usize::from(row.rationales.len() > 1 && observed.is_some());
        let rationale = row.rationales.get(index).ok_or(INVALID)?;
        numerator += units * points;
        denominator += units;
        adapters.push(json!({
            "adapter_id": adapter.adapter_id,
            "label": adapter.label,
            "weight": adapter.weight,
            "emitted": observed.is_some(),
            "components": [{
                "key": adapter.default_component_key,
                "score": points as f64 / 100.0,
                "rationale": rationale,
                "evidence": [],
            }],
        }));
    }
    // Points are already in hundredths. Match the Python positive half-up
    // rounding before the existing claim composer applies ties-to-even.
    let hundredths = (2 * numerator + denominator) / (2 * denominator);
    Ok(json!({
        "domain": "mcp",
        "profile_id": spec.profile_id,
        "profile_version": spec.profile_version,
        "spec_id": spec.spec_id,
        "spec_version": spec.version,
        "score": hundredths as f64 / 100.0,
        "adapters": adapters,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Value {
        json!({"schema":REQUEST,"rubric_sha256":"da34c4cef5ce42c522aa02b8e40c97b00c6918d98f280e05261f8eeb2a050a3c","spec_sha256":"65647547fc1a7b6073470e1415ef742df36f45a5fd58348505ad45bd9d884ca5",
            "facts":{"parse_valid":true,"execution_score":0,"transport_score":3333,"named":true,"endpoint":false,"shape":true}})
    }

    #[test]
    fn inventory_manifest_domain_matches_python_claim_input() {
        let vectors: Vec<Value> = serde_json::from_str(include_str!(
            "../testdata/aibom_trust_claims/manifest_domain_vectors.json"
        ))
        .unwrap();
        assert_eq!(vectors.len(), 10);
        for (index, vector) in vectors.iter().enumerate() {
            assert_eq!(
                inventory_domain(&vector["facts"]).unwrap(),
                vector["expected"],
                "vector {index}"
            );
        }
    }

    #[test]
    fn inventory_manifest_refuses_extra_and_impossible_facts() {
        for facts in [
            json!({"parse_valid":true,"named":false,"endpoint":true,"shape":true}),
            json!({"parse_valid":false,"named":false,"endpoint":false,"shape":true}),
            json!({"parse_valid":true,"named":true,"endpoint":true,"shape":true,"execution_score":10000}),
            json!({"parse_valid":true,"named":true,"endpoint":true}),
        ] {
            assert!(inventory_domain(&facts).is_err());
        }
    }

    #[test]
    fn preserved_zero_emission_and_exact_request_binding() {
        let encoded = serde_json::to_vec(&request()).unwrap();
        let actual = project(&encoded).unwrap();
        assert_eq!(
            actual["scores"],
            json!([10000, 0, 3333, 10000, null, 10000])
        );
        assert_eq!(actual["request_sha256"], digest(&encoded));
    }

    #[test]
    fn rejects_unbound_or_contradictory_facts() {
        let mut cases = vec![];
        for (key, value) in [
            ("execution_score", json!(10001)),
            ("named", json!(false)),
            ("parse_valid", json!(false)),
            ("raw_url", json!("synthetic")),
        ] {
            let mut r = request();
            r["facts"][key] = value;
            if key == "named" {
                r["facts"]["endpoint"] = json!(true);
            }
            cases.push(r);
        }
        let mut wrong = request();
        wrong["rubric_sha256"] = json!("wrong");
        cases.push(wrong);
        for r in cases {
            assert!(project(&serde_json::to_vec(&r).unwrap()).is_err());
        }
    }
}
