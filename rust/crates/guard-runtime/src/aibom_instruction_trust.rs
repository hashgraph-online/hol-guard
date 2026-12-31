//! Report-only instruction trust facts. They do not authorize any action.

use crate::mcp_trust_spec::{Mode, Spec};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

const RULE_DATA: &str = include_str!(
    "../../../../src/codex_plugin_scanner/guard/contracts/data/trust/instruction-rubric.v1.json"
);
const SPEC_DATA: &str = include_str!(
    "../../../../src/codex_plugin_scanner/guard/contracts/data/trust/instruction-baseline.v1.json"
);

fn baseline() -> &'static Spec {
    static SPEC: OnceLock<Spec> = OnceLock::new();
    SPEC.get_or_init(|| {
        let spec: Spec = serde_json::from_str(SPEC_DATA).expect("compiled instruction trust spec");
        assert_eq!(spec.adapters.len(), 5);
        for (index, adapter) in spec.adapters.iter().enumerate() {
            assert_eq!(adapter.component_keys, ["score"]);
            assert_eq!(adapter.default_component_key, "score");
            assert!(matches!(
                (&adapter.contribution_mode, index),
                (Mode::Conditional, 2) | (Mode::Universal, 0 | 1 | 3 | 4)
            ));
            assert!((0.0..=1.0).contains(&adapter.weight) && weight_units(adapter.weight) > 0);
            assert_eq!(
                f64::from(weight_units(adapter.weight)) / 100.0,
                adapter.weight
            );
        }
        assert_eq!(
            spec.adapters
                .iter()
                .map(|adapter| weight_units(adapter.weight))
                .sum::<u32>(),
            100
        );
        spec
    })
}

fn weight_units(weight: f64) -> u32 {
    (weight * 100.0).round() as u32
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Terms {
    scope: Vec<String>,
    boundary: Vec<String>,
    capability: Vec<String>,
    secret: Vec<String>,
    governance: Vec<String>,
    provenance: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    id: String,
    scores: Vec<u8>,
    rationales: [String; 2],
    evidence_limit: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rubric {
    schema: String,
    terms: Terms,
    operational_roles: Vec<String>,
    operational_kinds: Vec<String>,
    adapters: [Rule; 5],
}

fn rubric() -> &'static Rubric {
    static TABLE: OnceLock<Rubric> = OnceLock::new();
    TABLE.get_or_init(|| {
        let table: Rubric =
            serde_json::from_str(RULE_DATA).expect("compiled instruction trust rubric");
        assert_eq!(table.schema, "guard.instruction-trust-rubric.v1");
        for ((rule, length), adapter) in table
            .adapters
            .iter()
            .zip([16, 4, 4, 4, 4])
            .zip(&baseline().adapters)
        {
            assert_eq!(rule.id, adapter.adapter_id);
            assert_eq!(rule.scores.len(), length);
            assert!(rule.scores.iter().all(|score| *score <= 100));
            assert!(rule.evidence_limit <= 6);
        }
        table
    })
}

#[derive(Serialize)]
pub struct Adapter {
    pub score: u8,
    pub applicable: bool,
    pub rationale: &'static str,
    pub evidence: Vec<String>,
}

#[derive(Serialize)]
pub struct InstructionTrustFacts {
    pub score: f64,
    pub adapters: [Adapter; 5],
}

fn python_space(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '\u{1c}'..='\u{1f}')
}

fn python_linebreak(ch: char) -> bool {
    matches!(
        ch,
        '\n' | '\r' | '\u{0b}' | '\u{0c}' | '\u{1c}'
            ..='\u{1e}' | '\u{85}' | '\u{2028}' | '\u{2029}'
    )
}

fn python_word(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn term_matches(text: &str, term: &str) -> bool {
    if term.contains([' ', '-']) {
        return text.contains(term);
    }
    text.match_indices(term).any(|(i, term)| {
        !text[..i].chars().next_back().is_some_and(python_word)
            && !text[i + term.len()..]
                .chars()
                .next()
                .is_some_and(python_word)
    })
}

fn terms<'a>(text: &str, values: &'a [String]) -> Vec<&'a str> {
    values
        .iter()
        .map(String::as_str)
        .filter(|term| term_matches(text, term))
        .collect()
}

fn adapt(
    score: u8,
    rationale: &'static str,
    evidence: impl Iterator<Item = impl AsRef<str>>,
    max: usize,
) -> Adapter {
    Adapter {
        score,
        applicable: true,
        rationale,
        evidence: evidence
            .take(max)
            .map(|item| item.as_ref().to_owned())
            .collect(),
    }
}

pub fn analyze(
    text: &str,
    term_text: Option<&str>,
    is_json_object: bool,
    role: &str,
    item_kind: &str,
) -> Option<InstructionTrustFacts> {
    let text = text.trim_matches(python_space);
    if text.is_empty() {
        return None;
    }
    let mut lines = 0_usize;
    let mut first = Vec::with_capacity(3);
    let mut headings = Vec::with_capacity(3);
    for line in text
        .split(python_linebreak)
        .map(|line| line.trim_matches(python_space))
        .filter(|line| !line.is_empty())
    {
        lines += 1;
        if first.len() < 3 {
            first.push(line);
        }
        if headings.len() < 3 && line.starts_with('#') {
            headings.push(line);
        }
    }
    let table = rubric();
    let rules = &table.adapters;
    let line_bucket = (lines / 2).min(3);
    let structure_index =
        usize::from(is_json_object) * 8 + line_bucket * 2 + usize::from(!headings.is_empty());
    let structure = rules[0].scores[structure_index];
    let ascii_lower;
    let lower = if let Some(terms) = term_text {
        terms
    } else {
        ascii_lower = text.to_ascii_lowercase();
        &ascii_lower
    };
    let scope = terms(lower, &table.terms.scope);
    let boundary = terms(lower, &table.terms.boundary);
    let capability = terms(lower, &table.terms.capability);
    let secret = terms(lower, &table.terms.secret);
    let governance = terms(lower, &table.terms.governance);
    let mut provenance = terms(lower, &table.terms.provenance);
    if (lower.contains("http://") || lower.contains("https://")) && !provenance.contains(&"url") {
        provenance.push("url");
    }
    let operational = table.operational_roles.iter().any(|value| value == role)
        || table
            .operational_kinds
            .iter()
            .any(|value| value == item_kind);
    let safety_terms = !capability.is_empty() || !secret.is_empty();
    let boundaries =
        rules[2].scores[usize::from(!boundary.is_empty()) * 2 + usize::from(safety_terms)];
    let adapters = [
        adapt(
            structure,
            rules[0].rationales[usize::from(structure >= 80)].as_str(),
            if headings.is_empty() { first } else { headings }.into_iter(),
            rules[0].evidence_limit,
        ),
        adapt(
            rules[1].scores[scope.len().min(3)],
            rules[1].rationales[usize::from(!scope.is_empty())].as_str(),
            scope.iter(),
            rules[1].evidence_limit,
        ),
        if operational {
            adapt(
                boundaries,
                rules[2].rationales[usize::from(!boundary.is_empty() || safety_terms)].as_str(),
                boundary.iter().chain(&capability).chain(&secret),
                rules[2].evidence_limit,
            )
        } else {
            Adapter {
                score: 0,
                applicable: false,
                rationale: "",
                evidence: Vec::new(),
            }
        },
        adapt(
            rules[3].scores[governance.len().min(3)],
            rules[3].rationales[usize::from(!governance.is_empty())].as_str(),
            governance.iter(),
            rules[3].evidence_limit,
        ),
        adapt(
            rules[4].scores[provenance.len().min(3)],
            rules[4].rationales[usize::from(!provenance.is_empty())].as_str(),
            provenance.iter(),
            rules[4].evidence_limit,
        ),
    ];
    let (sum, denom) = adapters
        .iter()
        .zip(
            baseline()
                .adapters
                .iter()
                .map(|adapter| weight_units(adapter.weight)),
        )
        .filter(|(adapter, _)| adapter.applicable)
        .fold((0, 0), |(sum, denom), (adapter, weight)| {
            (sum + weight * u32::from(adapter.score), denom + weight)
        });
    // The operational lane has an exact hundredths numerator; the other denominator
    // is 75, so no outcome lies on a half-hundredth rounding boundary.
    let hundredths = (sum * 100 + denom / 2) / denom;
    Some(InstructionTrustFacts {
        score: f64::from(hundredths) / 100.0,
        adapters,
    })
}

pub(crate) const FEATURE: &str = "aibom-instruction-trust-claims-v2";
const MAX_INSTRUCTION_BYTES: usize = 256 * 1024;

pub(crate) fn domain_request(
    instruction: &serde_json::Value,
) -> Result<Option<serde_json::Map<String, serde_json::Value>>, &'static str> {
    use crate::runner_authority_op::ERR_INVALID;
    use serde_json::{json, Value};
    let fields = instruction
        .as_object()
        .filter(|fields| fields.len() == 5)
        .ok_or(ERR_INVALID)?;
    let text = fields
        .get("text")
        .and_then(Value::as_str)
        .filter(|value| value.len() <= MAX_INSTRUCTION_BYTES)
        .ok_or(ERR_INVALID)?;
    let role = fields
        .get("role")
        .and_then(Value::as_str)
        .filter(|value| value.len() <= 128)
        .ok_or(ERR_INVALID)?;
    let item_kind = fields
        .get("item_kind")
        .and_then(Value::as_str)
        .filter(|value| value.len() <= 64)
        .ok_or(ERR_INVALID)?;
    let json_object = fields
        .get("is_json_object")
        .and_then(Value::as_bool)
        .ok_or(ERR_INVALID)?;
    let term_text = match fields.get("term_text") {
        Some(Value::Null) if text.is_ascii() => None,
        Some(Value::String(value))
            if !text.is_ascii() && value.is_ascii() && value.len() <= MAX_INSTRUCTION_BYTES =>
        {
            Some(value.as_str())
        }
        _ => return Err(ERR_INVALID),
    };
    let Some(facts) = analyze(text, term_text, json_object, role, item_kind) else {
        return Ok(None);
    };
    let spec = baseline();
    let adapters = facts.adapters.into_iter().zip(&spec.adapters).map(|(adapter, metadata)| {
        let components = if adapter.applicable {
            vec![json!({
                "key": metadata.default_component_key, "score": adapter.score, "rationale": adapter.rationale, "evidence": adapter.evidence,
            })]
        } else {
            Vec::new()
        };
        json!({
            "adapter_id": metadata.adapter_id, "label": metadata.label, "weight": metadata.weight,
            "emitted": adapter.applicable, "components": components,
        })
    }).collect::<Vec<_>>();
    Ok(Some(
        [
            ("domain".to_owned(), json!("instructions")),
            ("profile_id".to_owned(), json!(spec.profile_id)),
            ("profile_version".to_owned(), json!(spec.profile_version)),
            ("spec_id".to_owned(), json!(spec.spec_id)),
            ("spec_version".to_owned(), json!(spec.version)),
            ("score".to_owned(), json!(facts.score)),
            ("adapters".to_owned(), json!(adapters)),
        ]
        .into_iter()
        .collect(),
    ))
}

#[cfg(test)]
#[path = "aibom_instruction_rubric_tests.rs"]
mod rubric_tests;
