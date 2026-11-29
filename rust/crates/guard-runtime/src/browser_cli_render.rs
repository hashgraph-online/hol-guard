//! Text for `hol-guard browser explain` and `report-prompt`. Every line comes from the native
//! answer; a missing field prints as `None` rather than failing the command.

use serde_json::{Map, Value};

/// A value as text: a string as itself, a missing value or null as `None`.
pub(super) fn show(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "None".to_owned(),
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
    }
}

fn object(value: Option<&Value>) -> Map<String, Value> {
    value
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

/// The items of a non-empty list joined with commas, or none.
fn listed(value: Option<&Value>) -> Option<String> {
    match value {
        Some(Value::Array(items)) if !items.is_empty() => Some(
            items
                .iter()
                .map(|item| show(Some(item)))
                .collect::<Vec<_>>()
                .join(", "),
        ),
        _ => None,
    }
}

pub(super) fn explained(answer: &Map<String, Value>) -> String {
    let driver = object(answer.get("driver"));
    let mut text = format!(
        "{} on {} ({})\n",
        show(answer.get("tool")),
        show(driver.get("name")),
        show(driver.get("id"))
    );
    if let Some(Value::Object(action)) = answer.get("action") {
        text.push_str(&format!("  intent: {}\n", show(action.get("intent"))));
        text.push_str(&format!("  verb: {}\n", show(action.get("verb"))));
        if let Some(flags) = listed(action.get("sensitive_surface_flags")) {
            text.push_str(&format!("  sensitive surfaces: {flags}\n"));
        }
    } else {
        text.push_str(&format!(
            "  unclassified: {}\n",
            show(answer.get("unclassified"))
        ));
    }
    let decision = object(answer.get("decision"));
    text.push_str(&format!(
        "Default decision: {} ({})\n",
        show(decision.get("action")),
        show(decision.get("summaryCode"))
    ));
    if let Some(risks) = listed(answer.get("riskCategories")) {
        text.push_str(&format!("Risk categories: {risks}\n"));
    }
    let grant = object(answer.get("grant"));
    if grant.get("eligible") == Some(&Value::Bool(true)) {
        text.push_str(&format!(
            "A temporary browser grant can cover this call ({}).\n",
            show(grant.get("category"))
        ));
    } else {
        text.push_str("No temporary browser grant can cover this call.\n");
    }
    text.push_str(
        "Saved approvals, workspace rules and device settings can still change the outcome.\n",
    );
    text
}

pub(super) fn report(answer: &Map<String, Value>) -> String {
    let skeleton = answer.get("skeleton").cloned().unwrap_or(Value::Null);
    let block = serde_json::to_string_pretty(&skeleton).unwrap_or_else(|_| "null".to_owned());
    format!(
        "Case skeleton for a browser review that should not have asked:\n\n```json\n{block}\n```\n\n\
         Every argument value is a placeholder and every site is synthetic. Read it before you paste \
         it into a public issue. Guard has not sent it anywhere.\n"
    )
}
