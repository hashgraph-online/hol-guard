//! What `hol-guard context lean --app claude-code` tells a person.

use serde_json::Value;

use super::switch;
use crate::context_usage_meter::grouped;

pub(super) fn state(state: &Value, changed: bool) -> String {
    let path = state["config_path"].as_str().unwrap_or("settings.json");
    match state["state"].as_str() {
        Some("on") => {
            let limit = grouped(state["limit"].as_u64().unwrap_or_default());
            let mut text = format!(
                "Lean sessions are on for Claude Code: it sums up older turns once a session \
                 passes about {limit} tokens, and Guard then gives it back your own messages and \
                 where the current job stands. The rest of the older turns it knows only from \
                 the summary.\n"
            );
            text.push_str(if state["subagents"] == Value::Bool(false) {
                "Sub-agents are off: Claude Code cannot use its Agent and Workflow tools.\n"
            } else {
                "Sub-agents work as before.\n"
            });
            if changed {
                text.push_str("Start a new Claude Code session to use it.\n");
            }
            text + &format!("Settings: {path}\n")
        }
        Some("yours") => format!(
            "Claude Code already has a summary limit you set in {path}, so Guard left it alone.\n"
        ),
        _ => format!("Lean sessions are off for Claude Code.\nSettings: {path}\n"),
    }
}

pub(super) fn failure(code: &str, held: Option<u64>) -> String {
    match code {
        switch::TOO_LARGE => format!(
            "Your recent Claude Code sessions hold up to {} tokens at the start or right after a \
             summary, so an earlier summary would come again and again. Nothing was changed. \
             --limit sets a size anyway.",
            grouped(held.unwrap_or_default())
        ),
        switch::NOT_INSTALLED => "Guard is not set up for Claude Code in this home. Run \
             `hol-guard install claude-code` first. Nothing was changed."
            .to_owned(),
        switch::ELSEWHERE => "CLAUDE_CONFIG_DIR points Claude Code at another folder, which Guard \
             does not manage. Nothing was changed."
            .to_owned(),
        switch::UNREADABLE => "Guard could not read Claude Code's settings.json as it expects it. \
             Nothing was changed."
            .to_owned(),
        switch::LIMIT => {
            "The limit must be between 48,000 and 500,000 tokens. Nothing was changed.".to_owned()
        }
        switch::BUSY => "Another Guard change is in progress. Nothing was changed. Try again in a \
             moment."
            .to_owned(),
        _ => format!(
            "Guard could not finish changing Claude Code's settings ({code}). Check with \
             `hol-guard context lean status --app claude-code`."
        ),
    }
}
