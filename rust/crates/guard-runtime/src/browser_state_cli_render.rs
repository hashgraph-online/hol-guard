//! Text for `hol-guard browser status|sites|grants|stop`. Every line comes from a daemon answer; a
//! missing field prints as `None` rather than failing the command.

use serde_json::{Map, Value};

use crate::daemon_cli_reply::{present, show};

const NO_SESSION_SITE: &str = "a site no live session is on";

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
    ) + &unused(grant)
}

/// Names a grant nobody uses, so the user can remove it.
fn unused(grant: &Map<String, Value>) -> String {
    let days = grant.get("unused_days").and_then(Value::as_i64);
    match days.filter(|_| is_true(grant, "unused")) {
        Some(days) => format!("  not used for {days} days"),
        None => String::new(),
    }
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

/// The one status line, then each browser Guard does not protect with the step that fixes it.
fn protection(read: Option<&Value>) -> String {
    let headline = read.and_then(|read| read.get("headline"));
    if !present(headline) {
        return "Browser protection: status not known. Run hol-guard doctor.\n".to_owned();
    }
    let mut text = show(headline) + "\n";
    for route in rows(read.and_then(|read| read.get("routes"))) {
        if route.get("state").and_then(Value::as_str) != Some("not_protected") {
            continue;
        }
        text.push_str(&format!(
            "  Not protected: {} in {}\n",
            show(route.get("driver_name")),
            show(route.get("harness_name")),
        ));
        let fix = route.get("fix");
        for (name, lead) in [("label", "  "), ("command", "  Run: ")] {
            let step = fix.and_then(|fix| fix.get(name));
            if present(step) {
                text.push_str(&format!("  {lead}{}\n", show(step)));
            }
        }
    }
    text
}

pub(super) fn status(answer: &Map<String, Value>) -> String {
    let sessions = rows(answer.get("sessions"));
    let live = rows(answer.get("live"));
    let mut text = protection(answer.get("protection"));
    if sessions.is_empty() && live.is_empty() {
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
    for live in live {
        text.push_str(&format!(
            "{}  {}  {}\n",
            show(live.get("session")),
            show(live.get("harness")),
            show(live.get("state")),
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

pub(super) fn stopped(answer: &Map<String, Value>) -> String {
    let count = |key: &str| answer.get(key).and_then(Value::as_i64).unwrap_or(0);
    let mut text = format!(
        "Stopped {} browser session(s) and removed {} session grant(s).\n",
        count("sessions"),
        count("grants_removed"),
    );
    if count("grants_left") > 0 {
        text.push_str(&format!(
            "{} session grant(s) could not be removed. The stopped session cannot use them.\n",
            count("grants_left")
        ));
    }
    text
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

pub(super) fn weekly_note(answer: &Map<String, Value>) -> String {
    let on = answer.get("on").and_then(Value::as_bool) == Some(true);
    format!("The weekly note is {}.\n", if on { "on" } else { "off" })
}
