//! The Claude Code bridge's browser page steps (`hook_direct_site_grant_page_bridge.rs`), run
//! around whichever lane decides the hook: the resident or the daemon.

use std::path::Path;

use serde_json::{Map, Value};

use crate::claude_hook_bridge::home_directory;
use crate::claude_hook_bridge_render::{deny_event, event_name};
use crate::hook_direct::saved_decision::review_request::browser::HookLaunch;
use crate::hook_direct::saved_decision::site_grant::page::bridge;
use crate::hook_watch_posture::harness_in_watch;

const UNSETTLED: &str = "HOL Guard stopped this browser action because it could not reset the \
browser page it remembers for this session. Try the action again.";

/// The hook's answer when a `PreToolUse` call may leave a page Guard could not stop remembering;
/// `None` lets the call be decided.
pub(crate) fn before(harness: &str, data: &str, guard_home: &Path) -> Option<String> {
    let event = event_name(data);
    if event.name != "PreToolUse" {
        return None;
    }
    let payload = payload(data)?;
    let home = home_directory();
    let home = home.as_deref().and_then(Path::to_str);
    if bridge::settle(harness, &payload, guard_home, launch(&payload, home)) {
        return None;
    }
    // Watch records and never stops a call; nothing scoped by the page is decided there either.
    if harness_in_watch(guard_home, harness) {
        return None;
    }
    Some(deny_event(&event, UNSETTLED))
}

/// Confirms a navigation's page from its `PostToolUse` answer.
pub(crate) fn after(harness: &str, data: &str, guard_home: &Path) {
    if event_name(data).name != "PostToolUse" {
        return;
    }
    let Some(payload) = payload(data) else {
        return;
    };
    let home = home_directory();
    let home = home.as_deref().and_then(Path::to_str);
    bridge::confirm(harness, &payload, guard_home, launch(&payload, home));
}

fn payload(data: &str) -> Option<Map<String, Value>> {
    match serde_json::from_str(data).ok()? {
        Value::Object(payload) => Some(payload),
        _ => None,
    }
}

fn launch<'a>(payload: &'a Map<String, Value>, home: Option<&'a str>) -> HookLaunch<'a> {
    HookLaunch {
        workspace: payload.get("cwd").and_then(Value::as_str),
        home_dir: home,
    }
}
