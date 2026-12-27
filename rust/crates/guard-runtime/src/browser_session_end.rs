//! The clean end of a browser session (BPN-T098).
//!
//! When a relay's driver has gone, Guard has closed the protocol relay and stopped the browser it
//! started, whose throwaway profile and debugging pipe go with it (`mcp_relay_browser_managed.rs`).
//! What is left in the store is what the user allowed for that session only, its row on the live
//! strip, and its pairing with the harness session it served. That harness session has a name of its
//! own, under which the hook lists it and saves a session-only answer, so what is left under that
//! name goes too, unless another live relay still serves the same harness session. The relay names
//! its session to the daemon, which removes all of it:
//!
//! | Route                       | Method | Body                   | Answer                 |
//! | --------------------------- | ------ | ---------------------- | ---------------------- |
//! | `/v1/browser/session/ended` | POST   | `{"session": "<id>"}`  | `{"grants_removed": n, "grants_left": n}` |
//!
//! It needs no proof: it only takes permissions away, and only the session's own relay knows its
//! random id. A relay that is killed never says goodbye. Its grants then stay listed until they
//! expire, but they cover nothing, because no later session gets the same id.
//!
//! The relay also says where the session's downloads are. That line goes to the server's log and
//! is not kept: the stored history names no folder.

use std::collections::BTreeSet;
use std::path::Path;

use rusqlite::Connection;
use serde_json::{json, Value};

use crate::browser_grant_scope::session_ref_digest;
use crate::browser_live::strip::{self, grants_session};
use crate::browser_live::{ended as session_ended, now_ms};
use crate::browser_routes::{
    error, every_live_grant, ok, read_body, BrowserContext, LiveGrant, RouteAnswer, INVALID_REQUEST,
};
use crate::daemon_client::exchange_json;
use crate::daemon_policy_authority::load_running_guard_daemon_identity;
use crate::provider_noise_session::valid_session;
use crate::relay_session_handoff;

pub(crate) const ENDED: &str = "/v1/browser/session/ended";
/// The agent waits for the relay to exit, so a daemon that does not answer is left alone.
const TIMEOUT_MS: u64 = 2_000;

/// The grants of the session `body` names, for the edge to clear. The session leaves the live strip
/// and its pairing here.
pub(crate) fn grants(
    context: &BrowserContext<'_>,
    body: &[u8],
) -> Result<Vec<LiveGrant>, RouteAnswer> {
    let fields = read_body(body)?;
    let session = fields
        .get("session")
        .and_then(Value::as_str)
        .filter(|session| fields.len() == 1 && valid_session(session))
        .ok_or_else(|| error(400, INVALID_REQUEST))?;
    let names = names(context.connection, session);
    let grants = of_names(context, &names)?;
    let now_ms = now_ms();
    for name in &names {
        // Noted first, so a call still waiting to be written cannot list the session again. A row
        // that could not go ages out, as the row of a killed relay does.
        let _ = session_ended::note(context.connection, name, now_ms);
        let _ = strip::ended(context.connection, name);
    }
    let _ = relay_session_handoff::unpair(context.connection, session);
    Ok(grants)
}

/// The answer once the edge has tried to clear them. A grant that could not be cleared is counted
/// as left; it covers no later session.
pub(crate) fn ended(cleared: &[Option<i64>]) -> RouteAnswer {
    ok(json!({
        "grants_removed": cleared.iter().flatten().sum::<i64>(),
        "grants_left": cleared.iter().filter(|cleared| cleared.is_none()).count(),
    }))
}

/// The names the relay's session is kept under: its own, and those of the harness sessions only it
/// serves.
fn names(connection: &Connection, session: &str) -> BTreeSet<String> {
    let served = relay_session_handoff::served_alone(connection, session).unwrap_or_default();
    session_ref_digest(Some(session))
        .into_iter()
        .chain(served)
        .collect()
}

fn of_names(
    context: &BrowserContext<'_>,
    names: &BTreeSet<String>,
) -> Result<Vec<LiveGrant>, RouteAnswer> {
    let mut grants = every_live_grant(context)?;
    grants.retain(|grant| grants_session(&grant.artifact_id, names));
    Ok(grants)
}

/// Ends this relay's browser session: says where its downloads are and, only when the session left
/// something in the store, has the daemon remove it.
pub(crate) fn finish(guard_home: &Path) {
    for line in crate::browser_relay_download::saved_lines() {
        crate::runtime_output::stderr_line(format_args!("hol-guard mcp-relay: {line}"));
    }
    let Some(session) = crate::mcp_relay_resident::request::noise_session() else {
        return;
    };
    if !left_something(guard_home, &session) {
        return;
    }
    let Some(daemon) = load_running_guard_daemon_identity(guard_home) else {
        return;
    };
    let (url, auth) = daemon.into_parts();
    // Nothing depends on the answer: a grant left behind covers no later session.
    let _ = exchange_json(
        &url,
        &auth,
        "POST",
        ENDED,
        Some(json!({ "session": session })),
        TIMEOUT_MS,
    );
}

fn left_something(guard_home: &Path, session: &str) -> bool {
    use crate::local_store_read::{open_read_only, STORE_FILE_NAME};

    let Ok(Some(connection)) = open_read_only(&guard_home.join(STORE_FILE_NAME)) else {
        return false;
    };
    let context = BrowserContext {
        connection: &connection,
        now_ms: u64::try_from(crate::browser_live::now_unix()).unwrap_or(0) * 1_000,
    };
    let listed = session_ref_digest(Some(session))
        .is_some_and(|key| strip::is_listed(&connection, &key).unwrap_or(false));
    listed
        || relay_session_handoff::relay_paired(&connection, session)
        || of_names(&context, &names(&connection, session)).is_ok_and(|grants| !grants.is_empty())
}

#[cfg(test)]
#[path = "browser_session_end_tests.rs"]
mod tests;
