//! Text for `hol-guard browser explain`, `report-prompt` and `why`. Every line comes from the
//! native answer; a missing field prints as `None` rather than failing the command.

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

pub(super) fn why(answer: &Map<String, Value>) -> String {
    let rule = object(answer.get("rule"));
    let mut text = format!(
        "Browser review {} ({}, {})\n",
        show(answer.get("request_id")),
        show(answer.get("harness")),
        show(answer.get("status"))
    );
    text.push_str(&format!(
        "Rule: {} (from {})\n",
        show(rule.get("action")),
        show(rule.get("source"))
    ));
    let held = object(answer.get("held"));
    if !held.is_empty() {
        text.push_str("Guard held this step and asked nobody.\n");
        text.push_str(&format!("  Why: {}\n", show(held.get("why"))));
        text.push_str(&format!("  To allow it: {}\n", show(held.get("change"))));
    }
    let facts = answer.get("facts").and_then(Value::as_array);
    if let Some(facts) = facts.filter(|facts| !facts.is_empty()) {
        text.push_str("Facts:\n");
        for fact in facts.iter().filter_map(Value::as_object) {
            let value = listed(fact.get("value")).unwrap_or_else(|| show(fact.get("value")));
            text.push_str(&format!(
                "  {}: {} (from {})\n",
                show(fact.get("name")),
                value,
                show(fact.get("source"))
            ));
        }
    }
    if let Some(Value::Array(reasons)) = answer.get("reasons") {
        for reason in reasons.iter().filter_map(Value::as_object) {
            text.push_str(&format!("\n{}\n", show(reason.get("code"))));
            text.push_str(&format!("  Why: {}\n", show(reason.get("why"))));
            text.push_str(&format!("  Quieter: {}\n", show(reason.get("quieter"))));
        }
    }
    if let Some(codes) = listed(answer.get("other_codes")) {
        text.push_str(&format!(
            "\nOther reasons, not browser specific: {codes}. The approval card explains them.\n"
        ));
    }
    text
}

/// `browser explain --card`: the approval card the call would get, as plain text (BPN-T053).
pub(super) fn card(answer: &Map<String, Value>) -> String {
    let Some(Value::Object(card)) = answer.get("card") else {
        return format!(
            "No card: Guard does not classify this call ({}).\n\n{}",
            show(answer.get("unclassified")),
            explained(answer)
        );
    };
    let site = object(card.get("site"));
    let mut text = format!("{}\n", show(card.get("headline")));
    let origin = site.get("origin").and_then(Value::as_str).unwrap_or("none");
    text.push_str(&format!("  Site: {origin}\n"));
    if let Some(line) = card.get("site_unseen").and_then(Value::as_str) {
        text.push_str(&format!("  {line}.\n"));
    }
    text.push_str(&format!("  Browser: {}\n", show(card.get("profile_line"))));
    if let Some(provider) = card.get("runs_at").and_then(Value::as_str) {
        text.push_str(&format!(
            "  This browser runs at {provider}, not on this computer.\n"
        ));
    }
    if card.get("skips_browser_prompt") == Some(&Value::Bool(true)) {
        text.push_str("  This setup skips the browser's own permission prompt.\n");
    }
    if let Some(chips) = listed(card.get("risk_chips")) {
        text.push_str(&format!("  Can reach: {chips}\n"));
    }
    if let Some(line) = card.get("if_you_allow").and_then(Value::as_str) {
        text.push_str(&format!("{line}\n"));
    }
    let always = card
        .get("always_allow_label")
        .and_then(Value::as_str)
        .unwrap_or("Always allow this step");
    text.push_str(&format!("Choices: Allow once | {always} | Don't allow\n"));
    let decision = object(answer.get("decision"));
    text.push_str(&format!(
        "Default decision: {} ({})\n",
        show(decision.get("action")),
        show(decision.get("summaryCode"))
    ));
    text
}
