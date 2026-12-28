//! Terminal inspection facts, on the existing resident reply seam.
//! The Python consumer selects the terminal branch before this module is called.
//! No classifier, IO, native request, state mutation or new operation lives here.

use super::{
    block, classification, empty, list, obj, result, s, trace, trim, unavailable, Canonical,
    Display, PyVal,
};
use serde_json::Value;
use std::collections::BTreeSet;

pub(crate) const FEATURE: &str = "command-inspection-terminal-v1";
pub(crate) const VERSION: &str = "guard.command-inspection-terminal.v1";
pub(crate) const FIELD: &str = "_inspection_terminal";
const HTTP_CAP: usize = 1024 * 1024;
const FRAME_CAP: usize = 16 * 1024 * 1024;
const FACT_CAP: usize = HTTP_CAP - 64 * 1024;
const DISPLAY_MARGIN: usize = 20 * 1024;
const STATIC_EXPANSION: usize = 16 * 1024;

fn exact(v: &PyVal, keys: &[&str]) -> Option<()> {
    let rows = v.as_dict()?;
    (rows.len() == keys.len() && keys.iter().all(|k| v.get(k).is_some())).then_some(())
}
fn get<'a>(v: &'a PyVal, k: &str) -> Option<&'a PyVal> {
    v.get(k)
}
fn text<'a>(v: &'a PyVal, k: &str) -> Option<&'a str> {
    get(v, k)?.as_str()
}
fn nonempty<'a>(v: &'a PyVal, k: &str) -> Option<&'a str> {
    text(v, k).filter(|x| !x.is_empty())
}
fn optional<'a>(v: &'a PyVal, k: &str) -> Option<Option<&'a str>> {
    match get(v, k)? {
        PyVal::Null => Some(None),
        PyVal::Str(t) => Some(Some(t)),
        _ => None,
    }
}
fn flag(v: &PyVal, k: &str) -> Option<bool> {
    match get(v, k)? {
        PyVal::Bool(b) => Some(*b),
        _ => None,
    }
}
fn count(v: &PyVal, k: &str) -> Option<usize> {
    let PyVal::Int(n) = get(v, k)? else {
        return None;
    };
    n.parse::<usize>().ok().filter(|n| *n <= 4096)
}
fn texts(v: &PyVal, k: &str) -> Option<Vec<String>> {
    get(v, k)?
        .as_list()?
        .iter()
        .map(|x| x.as_str().map(str::to_owned))
        .collect()
}
fn objects<'a>(v: &'a PyVal, k: &str) -> Option<&'a [PyVal]> {
    let rows = get(v, k)?.as_list()?;
    rows.iter().all(|x| x.as_dict().is_some()).then_some(rows)
}
fn model<'a>(v: &'a PyVal, k: &str) -> Option<&'a PyVal> {
    let model = get(v, k)?;
    model.as_dict()?;
    Some(model)
}
fn preview(v: &PyVal) -> Option<Canonical> {
    exact(v, &["model", "normalized", "wrappers"])?;
    Some(Canonical {
        normalized: text(v, "normalized")?.to_owned(),
        wrappers: texts(v, "wrappers")?,
        #[cfg(test)]
        confidence: String::new(),
        model: model(v, "model")?.clone(),
    })
}
fn floor(v: &PyVal) -> Option<&str> {
    text(v, "floor").filter(|x| matches!(*x, "allow" | "monitor" | "review" | "block"))
}
fn admissible(v: &PyVal, depth: usize) -> bool {
    if depth > 96 {
        return false;
    }
    match v {
        PyVal::Null | PyVal::Bool(_) | PyVal::Str(_) => true,
        PyVal::Int(n) => n
            .parse::<i64>()
            .is_ok_and(|n| (-9_007_199_254_740_991..=9_007_199_254_740_991).contains(&n)),
        PyVal::Float(_) => false,
        PyVal::List(x) => x.len() <= 4096 && x.iter().all(|v| admissible(v, depth + 1)),
        PyVal::Dict(x) => x.len() <= 4096 && x.iter().all(|(_, v)| admissible(v, depth + 1)),
    }
}
fn ascii_upper(text: &str) -> Option<usize> {
    // serde_json validates scalar Unicode. Six ASCII bytes per UTF-16 unit
    // upper-bounds Python ensure_ascii escapes, including control characters.
    text.encode_utf16().count().checked_mul(6)?.checked_add(2)
}
fn wire_budget(v: &PyVal, raw_len: usize) -> Option<()> {
    let branch = text(v, "branch")?;
    let extra = match branch {
        "no_match" => ascii_upper(text(v, "command")?)?,
        "unavailable" if get(v, "canonical")? == &PyVal::Null => ascii_upper(text(v, "command")?)?,
        "review" => {
            let mut bytes = 0usize;
            for (group, key) in [("extensions", "extension_id"), ("rules", "rule_id")] {
                for row in objects(v, group)? {
                    bytes = bytes.checked_add(ascii_upper(text(row, key)?)?.checked_add(1)?)?;
                }
            }
            bytes
        }
        _ => 0,
    };
    (raw_len <= FACT_CAP
        && raw_len
            .checked_add(extra)?
            .checked_add(STATIC_EXPANSION + DISPLAY_MARGIN)?
            <= HTTP_CAP
        && raw_len.checked_mul(2)?.checked_add(512)? <= FRAME_CAP)
        .then_some(())
}
struct TraceFacts<'a> {
    confidence: &'a str,
    minimum: &'a str,
    benign: bool,
    sensitive: bool,
    count: usize,
}
impl<'a> TraceFacts<'a> {
    fn from(v: &'a PyVal) -> Option<Self> {
        exact(
            v,
            &[
                "confidence",
                "native_minimum",
                "benign",
                "sensitive",
                "count",
            ],
        )?;
        Some(Self {
            confidence: text(v, "confidence")?,
            minimum: text(v, "native_minimum")?,
            benign: flag(v, "benign")?,
            sensitive: flag(v, "sensitive")?,
            count: count(v, "count")?,
        })
    }
    fn steps(&self) -> Vec<PyVal> {
        vec![
            trace(
                "canonical-parse",
                self.confidence,
                "Validated the request-bound native command model.",
            ),
            trace(
                "native-pre-tool-floor",
                self.minimum,
                "The native runtime's pre-tool floor; Guard hooks apply it before final policy.",
            ),
            trace(
                "benign-classification",
                if self.benign {
                    "matched"
                } else {
                    "not-matched"
                },
                "Used the native command decision's explicit benign classification.",
            ),
            trace(
                "sensitive-action-classification",
                if self.sensitive {
                    "matched"
                } else {
                    "not-matched"
                },
                "Ran the same sensitive command parser used by Guard harness hooks.",
            ),
            trace(
                "structured-rule-matching",
                self.count.to_string(),
                "Projected native observations onto versioned command rule metadata.",
            ),
        ]
    }
}
fn assemble(v: &PyVal, request: &str) -> Option<PyVal> {
    let command = text(v, "command")?;
    if command.is_empty()
        || command != trim(request)
        || super::exceeds_inspection_limit(command)
        || command.contains('\0')
    {
        return None;
    }
    match text(v, "branch")? {
        "unavailable" => {
            exact(v, &["command", "branch", "failed", "code", "canonical"])?;
            let canonical = match get(v, "canonical")? {
                PyVal::Null => None,
                other => Some(preview(other)?),
            };
            Some(unavailable(
                command,
                canonical.as_ref(),
                flag(v, "failed")?,
                optional(v, "code")?,
            ))
        }
        "named_block" => {
            exact(v, &["command", "branch", "canonical", "code", "reason"])?;
            let code = nonempty(v, "code")?;
            if matches!(
                code,
                "native_command_evaluation_failed" | "native_command_extension_evaluation_failed"
            ) {
                return None;
            }
            Some(block(
                command,
                &preview(get(v, "canonical")?)?,
                code,
                nonempty(v, "reason")?,
            ))
        }
        "hold" => hold(v, command),
        "no_match" => no_match(v, command),
        "review" => review(v, command),
        _ => None,
    }
}
fn hold(v: &PyVal, command: &str) -> Option<PyVal> {
    exact(
        v,
        &[
            "command",
            "branch",
            "model",
            "trace",
            "code",
            "reason",
            "native_floor",
            "normalized",
            "wrappers",
        ],
    )?;
    let facts = TraceFacts::from(get(v, "trace")?)?;
    let mut steps = facts.steps();
    let code = nonempty(v, "code")?;
    let reason = nonempty(v, "reason")?;
    let native_floor = text(v, "native_floor")
        .filter(|x| matches!(*x, "sandbox-required" | "require-reapproval"))?;
    steps.push(trace(
        "native-hook-decision",
        code,
        "The native pre-execution decision holds this command for review.",
    ));
    Some(result(Display {
        command,
        status: "review",
        classification: classification(
            true,
            false,
            None,
            reason,
            text(v, "normalized")?,
            &texts(v, "wrappers")?,
        ),
        floor: "review",
        rule_id: Some(code),
        model: model(v, "model")?,
        risk_classes: empty(),
        signals: empty(),
        extensions: empty(),
        rules: empty(),
        trace: steps,
        native: Some(obj([
            ("decision", s("deny")),
            ("minimum_action", s("review")),
            ("native_minimum_action", s(native_floor)),
            ("reason_code", s(code)),
            ("reason", s(reason)),
        ])),
    }))
}
fn no_match(v: &PyVal, command: &str) -> Option<PyVal> {
    exact(
        v,
        &["command", "branch", "model", "trace", "floor", "rule_id"],
    )?;
    let facts = TraceFacts::from(get(v, "trace")?)?;
    Some(result(Display{command,status:"no_match",
        classification:classification(false,facts.benign,None,"No built-in command safety extension or sensitive-action rule matched. Your policy is applied when an agent runs the command through Guard's hooks.",command,&[]),
        floor:floor(v)?,rule_id:optional(v,"rule_id")?,model:model(v,"model")?,risk_classes:empty(),signals:empty(),extensions:empty(),rules:empty(),trace:facts.steps(),native:None}))
}
fn review(v: &PyVal, command: &str) -> Option<PyVal> {
    exact(
        v,
        &[
            "command",
            "branch",
            "model",
            "trace",
            "floor",
            "rule_id",
            "reason",
            "action",
            "normalized",
            "wrappers",
            "risk_classes",
            "signals",
            "risk_state",
            "extensions",
            "rules",
        ],
    )?;
    let facts = TraceFacts::from(get(v, "trace")?)?;
    let mut steps = facts.steps();
    let extensions = objects(v, "extensions")?;
    let rules = objects(v, "rules")?;
    if rules.len() != facts.count {
        return None;
    }
    let ext_ids = extensions
        .iter()
        .map(|row| nonempty(row, "extension_id"))
        .collect::<Option<Vec<_>>>()?;
    let rule_ids = rules
        .iter()
        .map(|row| nonempty(row, "rule_id"))
        .collect::<Option<Vec<_>>>()?;
    let owners = rules
        .iter()
        .map(|row| nonempty(row, "extension_id"))
        .collect::<Option<BTreeSet<_>>>()?;
    if ext_ids.windows(2).any(|pair| pair[0] >= pair[1])
        || owners.iter().copied().collect::<Vec<_>>() != ext_ids
    {
        return None;
    }
    let signals = objects(v, "signals")?;
    let risk = match text(v, "risk_state")? {
        "completed" if facts.sensitive || signals.is_empty() => trace(
            "risk-signal-derivation",
            "completed",
            &format!(
                "Derived {} existing Guard risk signal(s) from the classified artifact.",
                signals.len()
            ),
        ),
        "unavailable" if facts.sensitive && signals.is_empty() => trace(
            "risk-signal-derivation",
            "unavailable",
            "Native risk signals were unavailable; the review floor is unchanged.",
        ),
        _ => return None,
    };
    let ownership = ext_ids.join(",");
    let rule_names = rule_ids.join(",");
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
        if rule_names.is_empty() {
            "unowned"
        } else {
            &rule_names
        },
        "Selected every matching structured rule without making a policy decision.",
    ));
    steps.push(risk);
    let wrappers = texts(v, "wrappers")?;
    if wrappers.iter().collect::<BTreeSet<_>>().len() != wrappers.len() {
        return None;
    }
    Some(result(Display {
        command,
        status: "review",
        classification: classification(
            true,
            facts.benign,
            optional(v, "action")?,
            text(v, "reason")?,
            text(v, "normalized")?,
            &wrappers,
        ),
        floor: floor(v)?,
        rule_id: optional(v, "rule_id")?,
        model: model(v, "model")?,
        risk_classes: super::strings(&texts(v, "risk_classes")?),
        signals: list(signals.to_vec()),
        extensions: list(extensions.to_vec()),
        rules: list(rules.to_vec()),
        trace: steps,
        native: None,
    }))
}
fn project(raw: &str, command: &str) -> Option<PyVal> {
    if !raw.is_ascii() || raw.len() > FACT_CAP {
        return None;
    }
    // The existing legacy parser maps lone surrogates to U+FFFD; do not use
    // it before strict serde validation. A lossless paired UTF16 wire is
    // accepted only after the Python producer has rejected original code units.
    let _ = serde_json::from_str::<Value>(raw).ok()?;
    let envelope = crate::pyjson::parse_unique(raw).ok()?;
    exact(&envelope, &["schema", "facts"])?;
    if text(&envelope, "schema")? != VERSION || !admissible(&envelope, 0) {
        return None;
    }
    let facts = get(&envelope, "facts")?;
    wire_budget(facts, raw.len())?;
    let output = assemble(facts, command)?;
    if serde_json::to_vec(&output.to_json()?).ok()?.len() > HTTP_CAP - DISPLAY_MARGIN {
        return None;
    }
    Some(output)
}
/// Models only the same internal reply handoff, not an HTTP route.
pub(crate) fn reply(wire: &Value, command: &str, offered: bool) -> Option<(u16, Value, bool)> {
    let object = wire.as_object()?;
    let status = u16::try_from(object.get("status")?.as_u64()?)
        .ok()
        .filter(|n| (100..600).contains(n))?;
    let no_store = object.get("no_store")?.as_bool()?;
    if let Some(marker) = object.get(FIELD) {
        if !offered
            || status != 200
            || !no_store
            || object.len() != 3
            || object.contains_key("body")
        {
            return None;
        }
        let body = project(marker.as_str()?, command)?.to_json()?;
        return Some((status, body, no_store));
    }
    let body = object.get("body")?.as_object()?;
    Some((status, Value::Object(body.clone()), no_store))
}

#[cfg(test)]
#[path = "command_inspection_terminal_abi_tests.rs"]
mod tests;
