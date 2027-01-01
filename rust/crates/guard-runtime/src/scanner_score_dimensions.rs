//! Deterministic public score breakdown, not scanner eligibility or enforcement.
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

#[path = "scanner_score_decision.rs"]
mod decision;

pub(crate) const COMMAND: &str = "scanner-score-dimensions";
pub(crate) const FEATURE: &str = "native-scanner-score-dimensions-v1";
pub(crate) const DECISION_FEATURE: &str = "native-scanner-score-decision-v1";
const SCHEMA: &str = "guard.scanner-score-dimensions.v1";
const CONTRACT_SHA256: &str = "08437a8b8258679005f234e82ad67e3abddca0a74bdfebb0efdb5c5f19c19122";
const CONTRACT_JSON: &str = include_str!(
    "../../../../src/codex_plugin_scanner/guard/contracts/data/scanner/public-score-contract.v1.json"
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Versions {
    scan: String,
    release: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    static_findings: String,
    coverage: String,
    source_revision: String,
    package_digest: String,
    lockfiles: String,
    no_provenance: String,
    behavior: String,
    no_behavior: String,
    no_maintenance: String,
    release_stable: String,
    release_comparison: String,
    transparency: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScoreContract {
    schema: String,
    versions: Versions,
    dimensions: [(String, u8); 6],
    evidence: Evidence,
    reason_order: [String; 13],
    reason_caps: [String; 2],
    reason_tail: [String; 2],
}

fn score_contract() -> Result<&'static ScoreContract, &'static str> {
    static CONTRACT: OnceLock<Result<ScoreContract, &'static str>> = OnceLock::new();
    CONTRACT
        .get_or_init(|| {
            let raw = CONTRACT_JSON.replace("\r\n", "\n");
            if format!("{:x}", Sha256::digest(raw.as_bytes())) != CONTRACT_SHA256 {
                return Err("public score contract digest mismatch");
            }
            let parsed: ScoreContract =
                serde_json::from_str(&raw).map_err(|_| "invalid public score contract")?;
            if parsed.schema != "guard.public-score-contract.v1"
                || parsed
                    .dimensions
                    .iter()
                    .map(|(_, weight)| u16::from(*weight))
                    .sum::<u16>()
                    != 100
            {
                return Err("invalid public score contract");
            }
            Ok(parsed)
        })
        .as_ref()
        .map_err(|error| *error)
}

pub(crate) fn dimension_weights() -> Result<&'static [(String, u8); 6], &'static str> {
    Ok(&score_contract()?.dimensions)
}

#[cfg(test)]
const SCORE_VERSION: &str = "security-score.v4";
#[cfg(test)]
const RELEASE_VERSION: &str = "security-score.v5";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    new_findings: u32,
    previous_points: u32,
    current_points: u32,
    available: u32,
    changed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Facts {
    schema: String,
    score_version: String,
    effective_score: u8,
    coverage: u8,
    revision: bool,
    digest: bool,
    lockfile: bool,
    runtime_verified: bool,
    critical: bool,
    high: bool,
    policy_pass: bool,
    #[serde(default, deserialize_with = "present_release")]
    release: Option<Release>,
    #[serde(default, deserialize_with = "present_decision")]
    decision: Option<decision::DecisionFacts>,
}

fn present_release<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Release>, D::Error> {
    Release::deserialize(d).map(Some)
}

fn present_decision<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<decision::DecisionFacts>, D::Error> {
    decision::DecisionFacts::deserialize(d).map(Some)
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > 1024 {
        return Err("invalid scanner score request".into());
    }
    let facts: Facts =
        serde_json::from_slice(bytes).map_err(|_| "invalid scanner score request")?;
    let contract = score_contract()?;
    let labels = &contract.evidence;
    if facts.schema != SCHEMA
        || facts.score_version
            != if facts.release.is_some() {
                contract.versions.release.as_str()
            } else {
                contract.versions.scan.as_str()
            }
        || facts.effective_score > 100
        || facts.coverage > 100
    {
        return Err("invalid scanner score request".into());
    }
    let maintenance = match &facts.release {
        None => (0, labels.no_maintenance.as_str()),
        Some(pair) => {
            if !facts.revision
                || !facts.digest
                || facts.runtime_verified
                || pair.available == 0
                || pair.previous_points > pair.available
                || pair.current_points > pair.available
                || (100.0 * f64::from(pair.current_points) / f64::from(pair.available))
                    .round_ties_even()
                    != f64::from(facts.coverage)
            {
                return Err("invalid scanner release facts".into());
            }
            if pair.changed
                && pair.new_findings == 0
                && pair.current_points >= pair.previous_points
                && !facts.critical
                && !facts.high
                && facts.policy_pass
            {
                (25, labels.release_stable.as_str())
            } else {
                (0, labels.release_comparison.as_str())
            }
        }
    };
    let provenance: Vec<&str> = [
        (facts.revision, labels.source_revision.as_str()),
        (facts.digest, labels.package_digest.as_str()),
        (facts.lockfile, labels.lockfiles.as_str()),
    ]
    .into_iter()
    .filter_map(|(present, label)| present.then_some(label))
    .collect();
    let provenance_evidence = if provenance.is_empty() {
        labels.no_provenance.clone()
    } else {
        provenance.join("+")
    };
    let scores: [(u8, &str); 6] = [
        (facts.effective_score, labels.static_findings.as_str()),
        (facts.coverage, labels.coverage.as_str()),
        (provenance.len() as u8 * 25, &provenance_evidence),
        (
            if facts.runtime_verified { 100 } else { 0 },
            if facts.runtime_verified {
                labels.behavior.as_str()
            } else {
                labels.no_behavior.as_str()
            },
        ),
        maintenance,
        (
            if facts.revision || facts.digest {
                100
            } else {
                50
            },
            labels.transparency.as_str(),
        ),
    ];
    let dimensions = contract.dimensions.iter().zip(scores);
    let total = dimensions
        .clone()
        .map(|((_, weight), (score, _))| u16::from(score) * u16::from(*weight))
        .sum();
    let (weighted, reason) = if facts.critical || !facts.policy_pass {
        (0, Some(contract.reason_caps[0].as_str()))
    } else if facts.high {
        (
            round_weighted(total).min(69),
            Some(contract.reason_caps[1].as_str()),
        )
    } else {
        (round_weighted(total), None)
    };
    let breakdown: serde_json::Map<String, Value> = dimensions
        .map(|((name, weight), (score, evidence))| {
            (
                name.clone(),
                json!({ "score": score, "weight": weight, "evidence": evidence }),
            )
        })
        .collect();
    let mut response = json!({
        "schema": SCHEMA,
        "scoreVersion": facts.score_version,
        "scoreDimensions": breakdown,
        "weightedScore": weighted,
        "reasonCodes": reason.into_iter().collect::<Vec<_>>(),
    });
    if let Some(input) = &facts.decision {
        if (input.analyzer_complete && input.analyzer_gaps)
            || (facts.release.is_some()
                && (!input.checks_complete
                    || input.incomplete_integrations
                    || !input.analyzer_complete))
        {
            return Err("invalid scanner decision facts".into());
        }

        response["decision"] = decision::project(
            input,
            &decision::ScoreFacts {
                effective_score: facts.effective_score,
                coverage: facts.coverage,
                revision: facts.revision,
                digest: facts.digest,
                runtime_verified: facts.runtime_verified,
                critical: facts.critical,
                high: facts.high,
                policy_pass: facts.policy_pass,
                release: facts.release.is_some(),
            },
            reason,
            contract,
        );
    }
    Ok(response)
}

// Python round(n / 100) uses nearest, ties to even. Positive integer arithmetic
// avoids cross-platform floating-point behavior at the half-point boundaries.
fn round_weighted(total: u16) -> u16 {
    let whole = total / 100;
    let remainder = total % 100;
    whole + u16::from(remainder > 50 || (remainder == 50 && whole % 2 == 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> Value {
        json!({
            "schema": SCHEMA, "score_version": SCORE_VERSION, "effective_score": 100,
            "coverage": 100, "revision": true, "digest": true, "lockfile": false,
            "runtime_verified": true, "critical": false, "high": false, "policy_pass": true,
        })
    }

    #[test]
    fn complete_registry_is_shared_with_release_evidence() {
        let weights = dimension_weights().unwrap();
        assert_eq!(
            weights
                .each_ref()
                .map(|(name, weight)| (name.as_str(), *weight)),
            [
                ("securityBehavior", 30),
                ("packageProtocolConformance", 20),
                ("sourceDependencyProvenance", 15),
                ("runtimeBehavior", 15),
                ("maintenanceReliability", 10),
                ("transparency", 10)
            ]
        );
    }

    #[test]
    fn full_decision_preserves_previous_shape_and_gate_precedence() {
        let mut input = facts();
        let score = |value: &Value| project(&serde_json::to_vec(value).unwrap()).unwrap();
        let prior = score(&input);
        assert!(prior.get("decision").is_none());
        input["decision"] = json!({
            "checks_complete":true, "incomplete_integrations":false, "analyzer_complete":true,
            "analyzer_gaps":false, "verify_pass":true, "freshness":"fresh", "repository_policy":false
        });
        let projected = score(&input);
        assert_eq!(projected["decision"]["safetyGate"], "pass");
        assert_eq!(projected["decision"]["tier"], "verified");
        assert_eq!(projected["scoreDimensions"], prior["scoreDimensions"]);
        input["decision"]["freshness"] = json!("stale");
        assert_eq!(score(&input)["decision"]["safetyGate"], "review");
        input["high"] = json!(true);
        input["critical"] = json!(true);
        assert_eq!(score(&input)["decision"]["safetyGate"], "blocked");
        input["decision"]["analyzer_gaps"] = json!(true);
        assert!(project(&serde_json::to_vec(&input).unwrap()).is_err());
        input["decision"] = Value::Null;
        assert!(project(&serde_json::to_vec(&input).unwrap()).is_err());
    }

    #[test]
    fn ties_caps_and_hidden_fields() {
        assert_eq!((round_weighted(6250), round_weighted(6350)), (62, 64));
        let mut input = facts();
        let score = |value: &Value| project(&serde_json::to_vec(value).unwrap()).unwrap();
        assert_eq!(score(&input)["weightedScore"], 82);
        assert_eq!(
            score(&input)["scoreDimensions"]["maintenanceReliability"]["score"],
            0
        );
        input["high"] = json!(true);
        assert_eq!(score(&input)["weightedScore"], 69);
        input["policy_pass"] = json!(false);
        assert_eq!(score(&input)["weightedScore"], 0);
        input["surprise"] = json!(true);
        assert!(project(&serde_json::to_vec(&input).unwrap()).is_err());
    }

    #[test]
    fn release_requires_two_comparable_scans_and_preserves_caps() {
        let mut input = facts();
        let score = |value: &Value| project(&serde_json::to_vec(value).unwrap());
        input["release"] = Value::Null;
        assert!(score(&input).is_err());
        input["release"] = json!({"new_findings":0,"previous_points":90,"current_points":100,
            "available":100,"changed":true});
        assert!(score(&input).is_err());
        input["score_version"] = json!(RELEASE_VERSION);
        assert!(score(&input).is_err());
        input["runtime_verified"] = json!(false);
        let result = score(&input).unwrap();
        assert_eq!(result["weightedScore"], 70);
        assert_eq!(
            result["scoreDimensions"]["maintenanceReliability"]["score"],
            25
        );
        for (key, value) in [("new_findings", json!(1)), ("changed", json!(false))] {
            let mut sample = input.clone();
            sample["release"][key] = value;
            assert_eq!(
                score(&sample).unwrap()["scoreDimensions"]["maintenanceReliability"]["score"],
                0
            );
        }
        input["release"]["current_points"] = json!(80);
        assert!(score(&input).is_err());
        input["coverage"] = json!(80);
        assert_eq!(
            score(&input).unwrap()["scoreDimensions"]["maintenanceReliability"]["score"],
            0
        );
        input["critical"] = json!(true);
        assert_eq!(score(&input).unwrap()["weightedScore"], 0);
        input.as_object_mut().unwrap().remove("release");
        assert!(score(&input).is_err());
    }

    #[test]
    fn strict_facts() {
        for (field, value) in [
            ("coverage", json!(101)),
            ("score_version", json!("v0")),
            ("critical", json!(0)),
        ] {
            let mut input = facts();
            input[field] = value;
            assert!(project(&serde_json::to_vec(&input).unwrap()).is_err());
        }
        let mut input = facts();
        input.as_object_mut().unwrap().remove("digest");
        assert!(project(&serde_json::to_vec(&input).unwrap()).is_err());
        assert!(project(&[b' '; 1025]).is_err());
    }
}
