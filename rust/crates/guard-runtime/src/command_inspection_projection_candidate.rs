//! Complete command inspection display projection from already selected terminal facts.
//! Neither the production projection nor its synthetic oracle evaluates policy,
//! executes the target, acquires authority, calls a transport or mutates state.

use crate::{cursor_hook_command::py_space, pyjson::PyVal};
use guard_command::MAX_COMMAND_BYTES;
#[cfg(test)]
use std::collections::{BTreeMap, BTreeSet};

#[path = "command_inspection_projection_candidate_unavailable.rs"]
mod unavailable_projection;
#[cfg(test)]
use unavailable_projection::readiness;
use unavailable_projection::unavailable;

const SCHEMA: &str = "2";
fn obj<const N: usize>(items: [(&str, PyVal); N]) -> PyVal {
    PyVal::Dict(items.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}
fn s(value: impl AsRef<str>) -> PyVal {
    PyVal::Str(value.as_ref().to_owned())
}
fn opt(value: Option<&str>) -> PyVal {
    value.map_or(PyVal::Null, s)
}
fn b(value: bool) -> PyVal {
    PyVal::Bool(value)
}
fn empty() -> PyVal {
    PyVal::List(Vec::new())
}
fn strings(items: &[String]) -> PyVal {
    PyVal::List(items.iter().map(s).collect())
}
fn list(items: Vec<PyVal>) -> PyVal {
    PyVal::List(items)
}
fn trim(command: &str) -> &str {
    command.trim_matches(py_space)
}
fn exceeds_inspection_limit(command: &str) -> bool {
    command.len() > MAX_COMMAND_BYTES
}
fn present(value: Option<&str>) -> Option<&str> {
    value.filter(|s| !s.is_empty())
}

#[derive(Clone, Debug)]
struct Canonical {
    normalized: String,
    wrappers: Vec<String>,
    #[cfg(test)]
    confidence: String,
    model: PyVal,
}
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Floor {
    Allow,
    Monitor,
    Review,
    Block,
}
#[cfg(test)]
impl Floor {
    fn text(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Monitor => "monitor",
            Self::Review => "review",
            Self::Block => "block",
        }
    }
}
#[cfg(test)]
#[derive(Clone, Debug)]
struct Native {
    denied: bool,
    minimum: Option<String>,
    policy: Option<String>,
    reason: Option<String>,
    code: Option<String>,
    benign: bool,
    extension_error: bool,
}
#[cfg(test)]
#[derive(Clone, Debug)]
struct Owned {
    extension_id: String,
    rule_id: String,
    extension: PyVal,
    rule: PyVal,
}
#[cfg(test)]
#[derive(Clone, Debug)]
struct Evaluation {
    matched: bool,
    floor: Floor,
    rule_id: Option<String>,
    reason: Option<String>,
    action_class: Option<String>,
    risks: Vec<String>,
    matches: Vec<Owned>,
}
#[cfg(test)]
#[derive(Clone, Debug)]
struct ParserMatch {
    action_class: Option<String>,
    reason: Option<String>,
    wrappers: Vec<String>,
    command: String,
}
#[cfg(test)]
#[derive(Clone, Debug)]
enum Risk {
    NotRequested,
    Unavailable,
    Signals(Vec<PyVal>),
}
#[cfg(test)]
#[derive(Clone, Debug)]
enum Outcome {
    Unavailable {
        failed: bool,
        code: Option<String>,
        canonical: Option<Canonical>,
    },
    Evaluated {
        canonical: Canonical,
        native: Box<Native>,
        evaluation: Box<Evaluation>,
        parser: Option<ParserMatch>,
        risk: Risk,
    },
}
fn trace(step: &str, result: impl AsRef<str>, detail: &str) -> PyVal {
    obj([
        ("step", s(step)),
        ("result", s(result)),
        ("detail", s(detail)),
    ])
}
#[cfg(test)]
fn native_named_block(native: &Native) -> Option<(&str, &str)> {
    let code = present(native.code.as_deref())?;
    let reason = present(native.reason.as_deref())?;
    if !native.denied
        || native.minimum.as_deref() != Some("block")
        || matches!(
            code,
            "native_command_evaluation_failed" | "native_command_extension_evaluation_failed"
        )
    {
        return None;
    }
    Some((code, reason))
}
#[cfg(test)]
fn native_hold(native: &Native) -> Option<(&str, &str, &str)> {
    let floor = present(native.minimum.as_deref()).or(native.policy.as_deref())?;
    if !native.denied || !matches!(floor, "require-reapproval" | "sandbox-required") {
        return None;
    }
    Some((
        floor,
        present(native.code.as_deref())?,
        present(native.reason.as_deref())?,
    ))
}
fn classification(
    matched: bool,
    benign: bool,
    action: Option<&str>,
    reason: &str,
    normalized: &str,
    wrappers: &[String],
) -> PyVal {
    obj([
        ("matched", b(matched)),
        ("explicitly_benign", b(benign)),
        ("action_class", opt(action)),
        ("reason", s(reason)),
        ("normalized_command", s(normalized)),
        ("wrapper_chain", strings(wrappers)),
    ])
}
struct Display<'a> {
    command: &'a str,
    status: &'a str,
    classification: PyVal,
    floor: &'a str,
    rule_id: Option<&'a str>,
    model: &'a PyVal,
    risk_classes: PyVal,
    signals: PyVal,
    extensions: PyVal,
    rules: PyVal,
    trace: Vec<PyVal>,
    native: Option<PyVal>,
}
fn result(display: Display<'_>) -> PyVal {
    let Display {
        command,
        status,
        classification,
        floor,
        rule_id,
        model,
        risk_classes,
        signals,
        extensions,
        rules,
        trace,
        native,
    } = display;
    // Python insertion order is part of the public JSON serializer; insert the
    // optional native_decision exactly after controlling_rule_id.
    let mut fields = vec![
        ("schema_version".to_owned(), PyVal::Int(SCHEMA.to_owned())),
        ("status".to_owned(), s(status)),
        ("command".to_owned(), s(command)),
        ("classification".to_owned(), classification),
        ("risk_classes".to_owned(), risk_classes),
        ("minimum_action".to_owned(), s(floor)),
        ("controlling_rule_id".to_owned(), opt(rule_id)),
    ];
    if let Some(decision) = native {
        fields.push(("native_decision".to_owned(), decision));
    }
    fields.extend([
        ("signals".to_owned(), signals),
        ("extensions".to_owned(), extensions),
        ("rules".to_owned(), rules),
        ("command_model".to_owned(), model.clone()),
        ("trace".to_owned(), list(trace)),
        ("policy_evaluation".to_owned(), s("not_run")),
        ("side_effects".to_owned(), s("none")),
    ]);
    PyVal::Dict(fields)
}
fn block(command: &str, canonical: &Canonical, code: &str, reason: &str) -> PyVal {
    result(Display {
        command,
        status: "review",
        classification: classification(
            true,
            false,
            None,
            reason,
            &canonical.normalized,
            &canonical.wrappers,
        ),
        floor: "block",
        rule_id: Some(code),
        model: &canonical.model,
        risk_classes: empty(),
        signals: empty(),
        extensions: empty(),
        rules: empty(),
        trace: vec![
            trace(
                "native-command-evidence",
                "not-matched",
                "Extension rules could not be matched; the native pre-tool decision still applies.",
            ),
            trace(
                "native-hook-decision",
                code,
                "The native pre-execution decision blocks this command.",
            ),
        ],
        native: Some(obj([
            ("decision", s("deny")),
            ("minimum_action", s("block")),
            ("reason_code", s(code)),
            ("reason", s(reason)),
        ])),
    })
}
#[cfg(test)]
fn project(command: &str, outcome: &Outcome) -> Result<PyVal, &'static str> {
    let command = trim(command);
    if command.is_empty() {
        return Err("Command text cannot be empty");
    }
    let Outcome::Evaluated {
        canonical,
        native,
        evaluation,
        parser,
        risk,
    } = outcome
    else {
        let Outcome::Unavailable {
            failed,
            code,
            canonical,
        } = outcome
        else {
            unreachable!()
        };
        return Ok(unavailable(
            command,
            canonical.as_ref(),
            *failed,
            code.as_deref(),
        ));
    };
    if native.extension_error {
        return Ok(match native_named_block(native) {
            Some((code, reason)) => block(command, canonical, code, reason),
            None => unavailable(command, Some(canonical), true, None),
        });
    }
    let mut steps = vec![
        trace(
            "canonical-parse",
            &canonical.confidence,
            "Validated the request-bound native command model.",
        ),
        trace(
            "native-pre-tool-floor",
            present(native.minimum.as_deref()).unwrap_or("unknown"),
            "The native runtime's pre-tool floor; Guard hooks apply it before final policy.",
        ),
        trace(
            "benign-classification",
            if native.benign {
                "matched"
            } else {
                "not-matched"
            },
            "Used the native command decision's explicit benign classification.",
        ),
        trace(
            "sensitive-action-classification",
            if parser.is_some() {
                "matched"
            } else {
                "not-matched"
            },
            "Ran the same sensitive command parser used by Guard harness hooks.",
        ),
        trace(
            "structured-rule-matching",
            evaluation.matches.len().to_string(),
            "Projected native observations onto versioned command rule metadata.",
        ),
    ];
    if let Some((original, code, reason)) = native_hold(native) {
        if !evaluation.matched || (evaluation.floor == Floor::Allow && parser.is_none()) {
            steps.push(trace(
                "native-hook-decision",
                code,
                "The native pre-execution decision holds this command for review.",
            ));
            return Ok(result(Display {
                command,
                status: "review",
                classification: classification(
                    true,
                    false,
                    None,
                    reason,
                    &canonical.normalized,
                    &canonical.wrappers,
                ),
                floor: "review",
                rule_id: Some(code),
                model: &canonical.model,
                risk_classes: empty(),
                signals: empty(),
                extensions: empty(),
                rules: empty(),
                trace: steps,
                native: Some(obj([
                    ("decision", s("deny")),
                    ("minimum_action", s("review")),
                    ("native_minimum_action", s(original)),
                    ("reason_code", s(code)),
                    ("reason", s(reason)),
                ])),
            }));
        }
    }
    let parser_floor_review = parser.is_some() && evaluation.floor != Floor::Allow;
    if (!evaluation.matched && !parser_floor_review)
        || (evaluation.floor == Floor::Allow && parser.is_none())
    {
        return Ok(result(Display{command,status:"no_match",
            classification:classification(false,native.benign,None,
                "No built-in command safety extension or sensitive-action rule matched. Your policy is applied when an agent runs the command through Guard's hooks.",
                command,&[]),floor:evaluation.floor.text(),rule_id:evaluation.rule_id.as_deref(),model:&canonical.model,
            risk_classes:empty(),signals:empty(),extensions:empty(),rules:empty(),trace:steps,native:None}));
    }
    let (signals, risk_step) = match (parser, risk) {
        (None, _) => (
            empty(),
            trace(
                "risk-signal-derivation",
                "completed",
                "Derived 0 existing Guard risk signal(s) from the classified artifact.",
            ),
        ),
        (Some(_), Risk::Unavailable) => (
            empty(),
            trace(
                "risk-signal-derivation",
                "unavailable",
                "Native risk signals were unavailable; the review floor is unchanged.",
            ),
        ),
        (Some(_), Risk::Signals(items)) => (
            list(items.clone()),
            trace(
                "risk-signal-derivation",
                "completed",
                &format!(
                    "Derived {} existing Guard risk signal(s) from the classified artifact.",
                    items.len()
                ),
            ),
        ),
        (Some(_), Risk::NotRequested) => {
            return Err("inspection projection missing validated risk disposition")
        }
    };
    let extensions = evaluation
        .matches
        .iter()
        .map(|m| (&m.extension_id, &m.extension))
        .collect::<BTreeMap<_, _>>();
    let ownership = extensions
        .keys()
        .map(|id| id.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let rules = evaluation
        .matches
        .iter()
        .map(|m| m.rule_id.as_str())
        .collect::<Vec<_>>()
        .join(",");
    steps.push(trace(
        "extension-ownership",
        if ownership.is_empty() {
            "unowned"
        } else {
            &ownership
        },
        "Selected extension ownership from validated native observations.",
    ));
    steps.push(trace(
        "rule-ownership",
        if rules.is_empty() { "unowned" } else { &rules },
        "Selected every matching structured rule without making a policy decision.",
    ));
    steps.push(risk_step);
    let reason = present(evaluation.reason.as_deref())
        .or_else(|| parser.as_ref().and_then(|m| present(m.reason.as_deref())))
        .unwrap_or("Sensitive command matched without registered rule metadata.");
    let action = present(evaluation.action_class.as_deref())
        .or_else(|| parser.as_ref().and_then(|m| m.action_class.as_deref()));
    let normalized = parser
        .as_ref()
        .map_or(canonical.normalized.as_str(), |m| m.command.as_str());
    let mut seen = BTreeSet::new();
    let wrappers = canonical
        .wrappers
        .iter()
        .chain(parser.as_ref().into_iter().flat_map(|m| m.wrappers.iter()))
        .filter(|w| seen.insert(w.as_str().to_owned()))
        .cloned()
        .collect::<Vec<_>>();
    Ok(result(Display {
        command,
        status: "review",
        classification: classification(true, native.benign, action, reason, normalized, &wrappers),
        floor: evaluation.floor.text(),
        rule_id: evaluation.rule_id.as_deref(),
        model: &canonical.model,
        risk_classes: strings(&evaluation.risks),
        signals,
        extensions: list(extensions.into_values().cloned().collect()),
        rules: list(evaluation.matches.iter().map(|m| m.rule.clone()).collect()),
        trace: steps,
        native: None,
    }))
}

#[path = "command_inspection_terminal_abi.rs"]
pub(crate) mod terminal_abi;

#[cfg(test)]
#[path = "command_inspection_oracle_encoding.rs"]
mod oracle_encoding;
#[cfg(test)]
#[path = "command_inspection_projection_candidate_tests.rs"]
mod tests;
