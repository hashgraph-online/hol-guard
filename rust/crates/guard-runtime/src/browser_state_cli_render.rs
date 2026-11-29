//! Text for `hol-guard browser status|sites|grants`. Every line comes from a daemon answer; a
//! missing field prints as `None` rather than failing the command.

use serde_json::{Map, Value};

const NO_SESSION_SITE: &str = "a site no live session is on";

/// The value as a person reads it: text as is, a missing value as `None`.
fn show(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "None".to_owned(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Bool(true)) => "True".to_owned(),
        Some(Value::Bool(false)) => "False".to_owned(),
        Some(other) => other.to_string(),
    }
}

/// Whether the value says something: not missing, empty, zero or false.
fn present(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|number| number != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(fields)) => !fields.is_empty(),
    }
}

fn first_present(row: &Map<String, Value>, keys: &[&str]) -> String {
    keys.iter()
        .find(|key| present(row.get(**key)))
        .map_or_else(|| NO_SESSION_SITE.to_owned(), |key| show(row.get(*key)))
}

pub(super) fn is_true(answer: &Map<String, Value>, key: &str) -> bool {
    answer.get(key) == Some(&Value::Bool(true))
}

/// The objects in `value`, or none when it is not a list.
pub(super) fn rows(value: Option<&Value>) -> Vec<Map<String, Value>> {
    let Some(Value::Array(items)) = value else {
        return Vec::new();
    };
    items
        .iter()
        .map(|item| item.as_object().cloned().unwrap_or_default())
        .collect()
}

fn remaining(seconds: Option<&Value>) -> String {
    let Some(seconds) = seconds.and_then(Value::as_i64) else {
        return "until removed".to_owned();
    };
    if seconds >= 3600 {
        format!("{}h {}m left", seconds / 3600, seconds % 3600 / 60)
    } else if seconds >= 60 {
        format!("{}m left", seconds / 60)
    } else {
        format!("{seconds}s left")
    }
}

pub(super) fn grant_line(grant: &Map<String, Value>) -> String {
    let category = if present(grant.get("category")) {
        format!(" {}", show(grant.get("category")))
    } else {
        String::new()
    };
    format!(
        "#{}  {}{category}  {}  {}  {}",
        show(grant.get("decision_id")),
        show(grant.get("target")),
        first_present(grant, &["site"]),
        show(grant.get("harness")),
        remaining(grant.get("remaining_seconds")),
    )
}

pub(super) fn site_row_line(row: &Map<String, Value>) -> String {
    let detail: Vec<String> = ["category", "verb", "profile_mode"]
        .iter()
        .filter(|key| present(row.get(**key)))
        .map(|key| show(row.get(*key)))
        .collect();
    let suffix = if detail.is_empty() {
        String::new()
    } else {
        format!(" {}", detail.join(" "))
    };
    let expiry = if present(row.get("expires_at")) {
        format!("  until {}", show(row.get("expires_at")))
    } else {
        String::new()
    };
    format!(
        "#{}  {}  {}{suffix}  {}{expiry}",
        show(row.get("decision_id")),
        show(row.get("decision")),
        show(row.get("target")),
        first_present(row, &["site", "site_group"]),
    )
}

pub(super) fn status(answer: &Map<String, Value>) -> String {
    let sessions = rows(answer.get("sessions"));
    let mut text = String::new();
    if sessions.is_empty() {
        text.push_str("No live browser sessions.\n");
    }
    for session in &sessions {
        let origin = if present(session.get("current_origin")) {
            show(session.get("current_origin"))
        } else {
            "no page yet".to_owned()
        };
        let shared = if is_true(session, "shared_profile") {
            "  shared profile"
        } else {
            ""
        };
        text.push_str(&format!(
            "{}  {}{shared}  {origin}\n",
            show(session.get("harness")),
            show(session.get("profile_mode")),
        ));
    }
    let grants = rows(answer.get("grants")).len();
    text.push_str(&format!("Live browser grants: {grants}\n"));
    text
}

pub(super) fn grants(answer: &Map<String, Value>) -> String {
    let grants = rows(answer.get("grants"));
    if grants.is_empty() {
        return "No live browser grants.\n".to_owned();
    }
    grants
        .iter()
        .map(|grant| grant_line(grant) + "\n")
        .collect()
}

pub(super) fn sites(answer: &Map<String, Value>) -> String {
    let sites = rows(answer.get("sites"));
    if sites.is_empty() {
        return "Guard remembers no browser sites.\n".to_owned();
    }
    sites.iter().map(|row| site_row_line(row) + "\n").collect()
}

pub(super) fn revoked(answer: &Map<String, Value>) -> String {
    let id = show(answer.get("decision_id"));
    if is_true(answer, "revoked") {
        format!("Revoked grant #{id}.\n")
    } else {
        format!("Grant #{id} was already gone.\n")
    }
}

pub(super) fn blocked(answer: &Map<String, Value>) -> String {
    let site = show(answer.get("site"));
    if is_true(answer, "already_blocked") {
        format!("{site} is already blocked for every agent. Nothing changed.\n")
    } else {
        format!("Blocked {site} for every agent until you forget it.\n")
    }
}

pub(super) fn forgotten(answer: &Map<String, Value>) -> String {
    let site = show(answer.get("site"));
    if is_true(answer, "nothing_remembered") {
        format!("Guard remembers nothing for {site}. Nothing changed.\n")
    } else {
        format!(
            "Forgot {} remembered row(s) for {site}.\n",
            show(answer.get("forgotten"))
        )
    }
}

/// The preview line before a block is confirmed.
pub(super) fn block_preview(preview: &Map<String, Value>) -> String {
    let target = if preview.get("target").and_then(Value::as_str) == Some("deny-site-group") {
        "every page of the site"
    } else {
        "this origin"
    };
    format!(
        "Blocking {} ({target}) for every agent until you forget it.\n",
        show(preview.get("site"))
    )
}

/// The preview lines before a forget is confirmed.
pub(super) fn forget_preview(preview: &Map<String, Value>) -> String {
    let mut text = format!("Forgetting {} removes:\n", show(preview.get("site")));
    for row in rows(preview.get("rows")) {
        text.push_str(&format!("  {}\n", site_row_line(&row)));
    }
    text
}
