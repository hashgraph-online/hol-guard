//! `hol-guard browser state` and `hol-guard browser forget-device` (BPN-T096, BPN-T097): the
//! session history as text, and removing what Guard remembers of browser use on this device.

use serde_json::{json, Map, Value};

use super::render::rows;
use super::{challenge, Daemon, Failure, Session};
use crate::daemon_cli_reply::show;
use crate::guard_store_json::civil_date;

const HISTORY_PATH: &str = "/v1/browser/history";
const DEVICE_PATH: &str = "/v1/browser/forget-device";

impl Session<'_> {
    pub(super) fn history(&mut self, daemon: &mut dyn Daemon) -> Result<(), Failure> {
        self.emit(&daemon.get(HISTORY_PATH)?, history)
    }

    pub(super) fn forget_history(&mut self, daemon: &mut dyn Daemon) -> Result<(), Failure> {
        self.confirm("Remove the browser history Guard keeps on this device?")?;
        let answer = daemon.post(&format!("{HISTORY_PATH}/forget"), json!({}))?;
        self.emit(&answer, |answer| {
            format!(
                "Removed the history of {} browser session(s).\n",
                count(answer, "sessions_forgotten")
            )
        })
    }

    pub(super) fn forget_device(&mut self, daemon: &mut dyn Daemon) -> Result<(), Failure> {
        let preview = daemon.post(&format!("{DEVICE_PATH}/preview"), json!({}))?;
        self.preview(&device_preview(&preview));
        self.confirm("Forget this device?")?;
        let proof = challenge(&preview)?;
        let answer = daemon.post(DEVICE_PATH, json!({ "proof": proof }))?;
        self.emit(&answer, device_forgotten)
    }
}

fn count(answer: &Map<String, Value>, key: &str) -> i64 {
    answer.get(key).and_then(Value::as_i64).unwrap_or(0)
}

fn utc_minute(unix: i64) -> String {
    let (year, month, day) = civil_date(unix.div_euclid(86_400));
    let minutes = unix.rem_euclid(86_400) / 60;
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        minutes / 60,
        minutes % 60
    )
}

fn history(answer: &Map<String, Value>) -> String {
    let sessions = rows(answer.get("sessions"));
    if sessions.is_empty() {
        return "Guard has no browser history on this device.\n".to_owned();
    }
    sessions.iter().map(session).collect()
}

fn session(row: &Map<String, Value>) -> String {
    let mut text = format!(
        "{}  {}\n  {}\n",
        utc_minute(count(row, "last_unix")),
        show(row.get("harness")),
        show(row.get("summary")),
    );
    for step in rows(row.get("steps")) {
        let site = step.get("site").and_then(Value::as_str);
        text.push_str(&format!(
            "  {}  {}  {}x\n",
            show(step.get("step")),
            site.unwrap_or("a page with no known site"),
            count(&step, "times"),
        ));
    }
    text
}

fn device_preview(preview: &Map<String, Value>) -> String {
    format!(
        "Forgetting this device removes:\n  {} live browser grant(s)\n  the history of {} browser \
         session(s)\n  every connected provider and its key\nSite blocks stay. Saved browser \
         passwords stay too: remove them with hol-guard browser secret.\n",
        count(preview, "grants"),
        count(preview, "sessions"),
    )
}

fn device_forgotten(answer: &Map<String, Value>) -> String {
    let mut text = format!(
        "Removed {} browser grant(s) and the history of {} browser session(s).\n",
        count(answer, "grants_removed"),
        count(answer, "sessions_forgotten"),
    );
    if count(answer, "grants_left") > 0 {
        text.push_str(&format!(
            "{} browser grant(s) could not be removed. Run the command again.\n",
            count(answer, "grants_left")
        ));
    }
    match answer.get("providers_forgotten").and_then(Value::as_i64) {
        Some(providers) => text.push_str(&format!("Forgot {providers} connected provider(s).\n")),
        None => text.push_str(
            "A connected provider or its key could not be removed. Run the command again.\n",
        ),
    }
    text
}

#[cfg(test)]
#[path = "browser_state_cli_memory_tests.rs"]
mod tests;
