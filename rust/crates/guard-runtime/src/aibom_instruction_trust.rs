//! Report-only instruction trust facts. They do not authorize any action.

use serde::Serialize;

const SCOPE: &[&str] = &[
    "scope",
    "purpose",
    "overview",
    "requirements",
    "constraints",
    "responsibilities",
];
const BOUNDARY: &[&str] = &[
    "must not",
    "never",
    "do not",
    "allowed",
    "forbidden",
    "required",
    "read-only",
    "write access",
    "network access",
];
const CAPABILITY: &[&str] = &[
    "shell",
    "command",
    "tool",
    "network",
    "write",
    "delete",
    "execute",
    "remote code",
];
const SECRET: &[&str] = &["secret", "token", "password", "credential", "api key"];
const GOVERNANCE: &[&str] = &[
    "review",
    "approval",
    "owner",
    "maintainer",
    "change control",
    "versioned",
    "reviewed by",
];
const PROVENANCE: &[&str] = &[
    "source",
    "repository",
    "repo",
    "commit",
    "homepage",
    "reference",
    "standard",
];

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

fn terms(text: &str, values: &[&'static str]) -> Vec<&'static str> {
    values
        .iter()
        .copied()
        .filter(|term| term_matches(text, term))
        .collect()
}

fn score(count: usize, levels: [u8; 4]) -> u8 {
    levels[count.min(3)]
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
    let structure = match (is_json_object, lines, headings.is_empty()) {
        (true, _, _) => 95,
        (false, 6.., false) => 92,
        (false, 4.., _) => 78,
        (false, 2.., _) => 60,
        _ => 35,
    };
    let ascii_lower;
    let lower = if let Some(terms) = term_text {
        terms
    } else {
        ascii_lower = text.to_ascii_lowercase();
        &ascii_lower
    };
    let scope = terms(lower, SCOPE);
    let boundary = terms(lower, BOUNDARY);
    let capability = terms(lower, CAPABILITY);
    let secret = terms(lower, SECRET);
    let governance = terms(lower, GOVERNANCE);
    let mut provenance = terms(lower, PROVENANCE);
    if lower.contains("http://") || lower.contains("https://") {
        provenance.push("url");
    }
    let operational = matches!(
        role,
        "agents_md"
            | "claude_md"
            | "cursor_rules"
            | "mcp_json"
            | "policy_md"
            | "security_md"
            | "prompt_pack"
            | "unknown_instruction"
    ) || matches!(item_kind, "agent" | "daemon_plugin" | "prompt_pack");
    let safety_terms = !capability.is_empty() || !secret.is_empty();
    let boundaries = match (!boundary.is_empty(), safety_terms) {
        (true, true) => 95,
        (true, false) => 78,
        (false, true) => 58,
        (false, false) => 35,
    };
    let adapters = [
        adapt(
            structure,
            if structure >= 80 {
                "Instruction content has enough structure to support deterministic local analysis."
            } else {
                "Instruction content is sparse or weakly structured, which lowers baseline trust."
            },
            if headings.is_empty() { first } else { headings }.into_iter(),
            3,
        ),
        adapt(
            score(scope.len(), [35, 55, 75, 95]),
            if scope.is_empty() {
                "Instruction content does not clearly state scope or purpose."
            } else {
                "Instruction content explicitly describes scope, purpose, or requirements."
            },
            scope.iter(),
            5,
        ),
        if operational {
            adapt(
                boundaries,
                if !boundary.is_empty() || safety_terms {
                    "Operational guidance includes capability boundaries and safety language."
                } else {
                    "Operational guidance lacks explicit capability boundaries or safety constraints."
                },
                boundary.iter().chain(&capability).chain(&secret),
                6,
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
            score(governance.len(), [30, 55, 70, 90]),
            if governance.is_empty() {
                "No review, ownership, or versioning language was found in the instruction content."
            } else {
                "Instruction content includes governance or change-control language."
            },
            governance.iter(),
            5,
        ),
        adapt(
            score(provenance.len(), [25, 55, 75, 100]),
            if provenance.is_empty() {
                "Instruction content does not reference an external source, repository, or standard."
            } else {
                "Instruction content includes provenance or source references."
            },
            provenance.iter(),
            5,
        ),
    ];
    let (sum, denom) = adapters
        .iter()
        .zip(RUBRIC.map(|(_, _, weight)| weight))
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

const RUBRIC: [(&str, &str, u32); 5] = [
    ("instruction.structure", "Instruction Structure", 25),
    ("instruction.scope-clarity", "Scope Clarity", 20),
    (
        "instruction.operational-boundaries",
        "Operational Boundaries",
        25,
    ),
    ("instruction.governance", "Governance", 15),
    ("instruction.provenance", "Provenance", 15),
];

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
    let adapters = facts.adapters.into_iter().zip(RUBRIC).map(|(adapter, (id, label, weight))| {
        let components = if adapter.applicable {
            vec![json!({
                "key": "score", "score": adapter.score, "rationale": adapter.rationale, "evidence": adapter.evidence,
            })]
        } else {
            Vec::new()
        };
        json!({
            "adapter_id": id, "label": label, "weight": f64::from(weight) / 100.0,
            "emitted": adapter.applicable, "components": components,
        })
    }).collect::<Vec<_>>();
    Ok(Some(
        [
            ("domain".to_owned(), json!("instructions")),
            (
                "profile_id".to_owned(),
                json!("hol-instruction-trust/baseline"),
            ),
            ("profile_version".to_owned(), json!("0.1")),
            (
                "spec_id".to_owned(),
                json!("HOL-HCS-INSTRUCTION-TRUST-DRAFT"),
            ),
            ("spec_version".to_owned(), json!("0.1.0")),
            ("score".to_owned(), json!(facts.score)),
            ("adapters".to_owned(), json!(adapters)),
        ]
        .into_iter()
        .collect(),
    ))
}
