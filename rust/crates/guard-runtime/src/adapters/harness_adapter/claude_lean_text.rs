//! What `hol-guard context lean --app claude-code` tells a person.

use serde_json::Value;

use super::switch;
use crate::context_usage_meter::grouped;

const NEW_SESSION: &str = "Start a new Claude Code session to use the change.\n";

pub(super) fn state(state: &Value, changed: bool) -> String {
    let path = state["config_path"].as_str().unwrap_or("settings.json");
    match state["state"].as_str() {
        Some("on") => {
            let limit = grouped(state["limit"].as_u64().unwrap_or_default());
            let mut text = format!(
                "Lean sessions are on for Claude Code: it sums up older turns once a session \
                 passes about {limit} tokens. Guard then hands back your latest messages and the \
                 state of the current job. The rest of the older turns it knows only from the \
                 summary.\n"
            );
            let off = |name: &str| state[name] == Value::Bool(false);
            text.push_str(match (off("subagents"), off("workflows")) {
                (true, true) => {
                    "Sub-agents are off: Claude Code cannot use its Agent and Workflow tools.\n"
                }
                (true, false) => {
                    "Sub-agents are off: Claude Code cannot use its Agent tool. Workflows stay on.\n"
                }
                (false, true) => {
                    "Sub-agents stay on. Workflows are off: Claude Code cannot use its Workflow tool.\n"
                }
                (false, false) => "Sub-agents and workflows stay on.\n",
            });
            if changed {
                text.push_str(NEW_SESSION);
            }
            text + &format!("Settings: {path}\n")
        }
        Some("yours") if changed => format!(
            "Guard took back the rest of what it had set in {path}. The summary limit there is \
             yours, so Guard left it alone.\n{NEW_SESSION}"
        ),
        Some("yours") => format!(
            "Claude Code already has a summary limit you set in {path}, so Guard left it alone.\n"
        ),
        _ => format!(
            "Lean sessions are off for Claude Code.\n{}Settings: {path}\n",
            if changed { NEW_SESSION } else { "" }
        ),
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
        switch::NOT_INSTALLED => "Guard's hooks for Claude Code are missing, incomplete or turned \
             off in this home. Run `hol-guard install claude-code` first, and check that \
             settings.json does not set disableAllHooks. Nothing was changed."
            .to_owned(),
        switch::OTHER_HOME => "Another Claude Code home that uses the same Guard home still has \
             settings from lean sessions. Turn them off there first. Nothing was changed."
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
