//! The session a Claude Code SessionStart event names, and how the prewarm hands it on.

use serde_json::Value;

/// A session the resident must forget what it showed.
pub(crate) const RESTARTED_SESSION_FLAG: &str = "--restarted-session";
/// A session Claude Code has just begun, so Guard sees all of it.
pub(crate) const STARTED_SESSION_FLAG: &str = "--started-session";

/// The warm request's name for the session behind `flag`.
pub(crate) fn warm_key(flag: &str) -> Option<&'static str> {
    match flag {
        RESTARTED_SESSION_FLAG => Some("restarted_session"),
        STARTED_SESSION_FLAG => Some("started_session"),
        _ => None,
    }
}

/// The id of a session Claude Code compacted or cleared, from its
/// SessionStart event. The agent no longer holds what the session was shown,
/// so CIGAR must send that code again. A resumed or new session gives none.
pub(crate) fn restarted_session(event: &[u8]) -> Option<String> {
    session_of(event, &["compact", "clear"])
}

/// The id of a new session. A resumed one read things Guard may not have seen.
pub(crate) fn started_session(event: &[u8]) -> Option<String> {
    session_of(event, &["startup"])
}

fn session_of(event: &[u8], sources: &[&str]) -> Option<String> {
    let event: Value = serde_json::from_slice(event).ok()?;
    if !sources.contains(&event.get("source")?.as_str()?) {
        return None;
    }
    let id = event.get("session_id")?.as_str()?.trim();
    (!id.is_empty() && id.len() <= 128 && id.bytes().all(|byte| byte.is_ascii_graphic()))
        .then(|| id.to_owned())
}
