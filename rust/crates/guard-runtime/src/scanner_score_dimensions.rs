//! Deterministic public score breakdown, not scanner eligibility or enforcement.
use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) const COMMAND: &str = "scanner-score-dimensions";
pub(crate) const FEATURE: &str = "native-scanner-score-dimensions-v1";
const SCHEMA: &str = "guard.scanner-score-dimensions.v1";
const SCORE_VERSION: &str = "security-score.v4";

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
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > 1024 {
        return Err("invalid scanner score request".into());
    }
    let facts: Facts =
        serde_json::from_slice(bytes).map_err(|_| "invalid scanner score request")?;
    if facts.schema != SCHEMA
        || facts.score_version != SCORE_VERSION
        || facts.effective_score > 100
        || facts.coverage > 100
    {
        return Err("invalid scanner score request".into());
    }
    let provenance: Vec<&str> = [
        (facts.revision, "source-revision-asserted"),
        (facts.digest, "package-digest-asserted"),
        (facts.lockfile, "lockfiles"),
    ]
    .into_iter()
    .filter_map(|(present, label)| present.then_some(label))
    .collect();
    let provenance_evidence = if provenance.is_empty() {
        "no-provenance-evidence".into()
    } else {
        provenance.join("+")
    };
    let dimensions: [(&str, u8, u8, &str); 6] = [
        (
            "securityBehavior",
            facts.effective_score,
            30,
            "static-findings",
        ),
        ("packageProtocolConformance", facts.coverage, 20, "coverage"),
        (
            "sourceDependencyProvenance",
            provenance.len() as u8 * 25,
            15,
            &provenance_evidence,
        ),
        (
            "runtimeBehavior",
            if facts.runtime_verified { 100 } else { 0 },
            15,
            if facts.runtime_verified {
                "behavior-receipt"
            } else {
                "no-behavior-receipt"
            },
        ),
        ("maintenanceReliability", 0, 10, "no-maintenance-evidence"),
        (
            "transparency",
            if facts.revision || facts.digest {
                100
            } else {
                50
            },
            10,
            "redacted-evidence",
        ),
    ];
    let total = dimensions
        .iter()
        .map(|(_, score, weight, _)| u16::from(*score) * u16::from(*weight))
        .sum();
    let (weighted, reason) = if facts.critical || !facts.policy_pass {
        (0, Some("score_capped_blocked"))
    } else if facts.high {
        (
            round_weighted(total).min(69),
            Some("score_capped_high_risk"),
        )
    } else {
        (round_weighted(total), None)
    };
    let breakdown: serde_json::Map<String, Value> = dimensions
        .into_iter()
        .map(|(name, score, weight, evidence)| {
            (
                name.into(),
                json!({ "score": score, "weight": weight, "evidence": evidence }),
            )
        })
        .collect();
    Ok(json!({
        "schema": SCHEMA,
        "scoreVersion": SCORE_VERSION,
        "scoreDimensions": breakdown,
        "weightedScore": weighted,
        "reasonCodes": reason.into_iter().collect::<Vec<_>>(),
    }))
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
