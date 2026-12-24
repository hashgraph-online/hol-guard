//! Text for `hol-guard integrations` provider commands. Every line comes from a daemon answer; a
//! missing field prints as `None` rather than failing the command.

use serde_json::{Map, Value};

use crate::daemon_cli_reply::{present, show};

fn object(value: Option<&Value>) -> Map<String, Value> {
    value
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

/// The items of a list as text, or none when it is not a list.
pub(super) fn strings(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items.iter().map(|item| show(Some(item))).collect(),
        _ => Vec::new(),
    }
}

/// The objects in a list, or none when it is not a list.
pub(super) fn rows(value: Option<&Value>) -> Vec<Map<String, Value>> {
    match value {
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_object).cloned().collect(),
        _ => Vec::new(),
    }
}

fn joined(items: &[String], empty: &str) -> String {
    if items.is_empty() {
        empty.to_owned()
    } else {
        items.join(", ")
    }
}

fn summary_line(summary: &Map<String, Value>) -> String {
    let verified = if summary.get("verified") == Some(&Value::Bool(true)) {
        "verified"
    } else {
        "unverified"
    };
    let capabilities = joined(&strings(summary.get("capabilities")), "no capabilities");
    format!(
        "{}  {}  {verified}  {capabilities}\n",
        show(summary.get("id")),
        show(summary.get("state")),
    )
}

fn setting_line(row: &Map<String, Value>) -> String {
    let fresh = if row.get("require_fresh_check") == Some(&Value::Bool(true)) {
        ", fresh check required"
    } else {
        ""
    };
    format!(
        "  {}: {}{fresh}\n",
        show(row.get("capability")),
        show(row.get("effect"))
    )
}

pub(super) fn list(answer: &Map<String, Value>) -> String {
    let providers = rows(answer.get("providers"));
    if providers.is_empty() {
        return "This Guard ships no provider integrations.\n".to_owned();
    }
    let mut text = String::new();
    for row in &providers {
        text.push_str(&summary_line(row));
        text.push_str(&format!(
            "    {}: {}\n",
            show(row.get("name")),
            show(row.get("summary"))
        ));
    }
    text
}

pub(super) fn detail(answer: &Map<String, Value>) -> String {
    let mut text = summary_line(&object(answer.get("summary")));
    let shares = joined(&strings(answer.get("shares")), "nothing");
    text.push_str(&format!("  Shares: {shares}\n"));
    let opt_in = joined(&strings(answer.get("enabled_opt_in_facts")), "none");
    text.push_str(&format!("  Opt-in facts shared: {opt_in}\n"));
    for row in rows(answer.get("settings")) {
        text.push_str(&setting_line(&row));
    }
    let verified_at = match answer.get("last_verified_at_ms") {
        None | Some(Value::Null) => "never".to_owned(),
        value => verified_time(value),
    };
    text.push_str(&format!("  Key last verified: {verified_at}\n"));
    for row in rows(answer.get("comparisons")) {
        text.push_str(&comparison_line(&row));
    }
    text.push_str(&noise(answer.get("noise")));
    text
}

/// How a capability that only records findings compares with Guard's own decisions so far.
fn comparison_line(row: &Map<String, Value>) -> String {
    let (compared, needed) = (count(row.get("compared")), count(row.get("needed")));
    let progress = if compared < needed {
        format!("{compared} of {needed} needed before it can ask")
    } else {
        format!("{compared} compared, it can be set to ask")
    };
    format!(
        "  Trial of {}: {progress}; {} agreed with Guard, {} would add a question, {} it missed\n",
        show(row.get("capability")),
        count(row.get("agreed")),
        count(row.get("provider_only")),
        count(row.get("guard_only")),
    )
}

/// A count the daemon reported, or zero when it is not a whole number of at least zero.
fn count(value: Option<&Value>) -> u64 {
    value.and_then(Value::as_u64).unwrap_or(0)
}

/// The native noise counts; the daemon owns every number.
fn noise(value: Option<&Value>) -> String {
    let Some(noise) = value.and_then(Value::as_object) else {
        return String::new();
    };
    let days = match count(noise.get("window_days")) {
        0 => 7,
        days => days,
    };
    let mut text = format!(
        "  Last {days} days: {} reviews ({} allowed through), {} blocks, {} held back by observe\n",
        count(noise.get("reviews")),
        count(noise.get("allowed_through")),
        count(noise.get("blocks")),
        count(noise.get("would_have_reviewed")),
    );
    let Some(codes) = noise.get("quieted_reason_codes").and_then(Value::as_object) else {
        return text;
    };
    let mut quieted: Vec<(&String, u64)> = codes
        .iter()
        .map(|(code, n)| (code, count(Some(n))))
        .collect();
    quieted.sort();
    if !quieted.is_empty() {
        let listed: Vec<String> = quieted
            .iter()
            .map(|(code, n)| format!("{code} ({n})"))
            .collect();
        text.push_str(&format!("  Quieted to findings: {}\n", listed.join(", ")));
    }
    text
}

pub(super) fn connect_preview(preview: &Map<String, Value>, opt_in: &[String]) -> String {
    let mut text = format!("Connecting {}.\n", show(preview.get("provider_id")));
    let shares = joined(&strings(preview.get("shares")), "nothing");
    text.push_str(&format!("  Sent with each lookup: {shares}\n"));
    if !opt_in.is_empty() {
        text.push_str(&format!(
            "  Also sent (you opted in): {}\n",
            opt_in.join(", ")
        ));
    }
    let hosts = strings(preview.get("hosts")).join(", ");
    text.push_str(&format!("  Only these hosts are called: {hosts}\n"));
    text
}

pub(super) fn disconnect_preview(preview: &Map<String, Value>) -> String {
    format!(
        "Disconnecting {} deletes its key and every cached answer.\n",
        show(preview.get("provider_id"))
    )
}

/// The connect route answers with the provider's detail, whose summary names it.
pub(super) fn connected(answer: &Map<String, Value>) -> String {
    let summary = object(answer.get("summary"));
    let id = summary.get("id").or_else(|| answer.get("provider_id"));
    format!("{} is connected.\n", show(id))
}

pub(super) fn disconnected(answer: &Map<String, Value>) -> String {
    let done = if answer.get("disconnected") == Some(&Value::Bool(true)) {
        "disconnected"
    } else {
        "was not connected"
    };
    format!("{} {done}.\n", show(answer.get("provider_id")))
}

pub(super) fn settings_preview(preview: &Map<String, Value>) -> String {
    let mut text = format!("New settings for {}:\n", show(preview.get("provider_id")));
    for row in rows(preview.get("settings")) {
        text.push_str(&setting_line(&row));
    }
    let opt_in = joined(&strings(preview.get("enabled_opt_in_facts")), "none");
    text.push_str(&format!("  Opt-in facts shared: {opt_in}\n"));
    text
}

pub(super) fn applied(answer: &Map<String, Value>) -> String {
    format!("Settings applied to {}.\n", show(answer.get("provider_id")))
}

pub(super) fn tested(answer: &Map<String, Value>) -> String {
    let signal = object(answer.get("signal"));
    let verdict = if present(signal.get("verdict")) {
        show(signal.get("verdict"))
    } else {
        "unknown".to_owned()
    };
    let reasons = joined(&strings(signal.get("reason_codes")), "none");
    format!(
        "{} answered {verdict} for {} (reasons: {reasons}).\n\
         The answer was not stored and changes no later decision.\n",
        show(answer.get("provider_id")),
        show(answer.get("capability")),
    )
}

/// A stored Unix time in milliseconds as a UTC time, or the raw value when it is not one.
fn verified_time(value: Option<&Value>) -> String {
    value
        .and_then(Value::as_i64)
        .and_then(chrono::DateTime::from_timestamp_millis)
        .map_or_else(
            || show(value),
            |time| time.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        )
}
