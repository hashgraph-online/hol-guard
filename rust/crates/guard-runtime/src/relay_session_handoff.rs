//! BP-T087: a `session-site` grant the hook honored, handed to Guard's relay for the same call.
//!
//! A `session-site` grant binds to the harness session it was given in. The hook knows that
//! session from its payload (`hook_direct_review_browser.rs`), but the relay a harness wraps a
//! browser server in sees only the MCP stream, so it has no trusted link to the session and a
//! grant the user gave on the hook's card never matched there. Under a remote-debugging profile a
//! `session-site` grant is the only grant that may cover a call, so the relay asked again for a
//! call the hook had just allowed.
//!
//! When the hook allows a call on a relayed launch under a site grant, it records a short-lived
//! row: the digest of the exact call (harness, the hook's server identity, tool, arguments) and
//! the digest of the harness session. The relay looks the call up when it decides the same call
//! and, when a row is live, also tries the hook's site selectors bound to that session
//! (`browser_grant_scope_site.rs`).
//!
//! The row only names a session. It grants nothing: the relay still needs an allow the approval
//! gate saved for exactly that session's selector, and a site block still wins. A row names one
//! exact call and expires after [`HANDOFF_SECONDS`], so it cannot carry a grant to another call.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};

use crate::local_store_read::STORE_FILE_NAME;

/// How long a handoff stays live. The relay decides the call right after the hook allows it.
pub(crate) const HANDOFF_SECONDS: i64 = 60;
/// The need a relay decision asks for a call's handoff with.
pub(crate) const NEED_KIND: &str = "relay_session_handoff";
const TABLE: &str = "guard_relay_session_handoffs";
const BUSY_TIMEOUT: Duration = Duration::from_millis(250);
const CREATE: &str = "create table if not exists guard_relay_session_handoffs (
    call_digest text primary key,
    session_ref_digest text not null,
    expires_unix integer not null
)";

/// The digest of the exact call a handoff names, or `None` when the call names no server
/// identity or tool, or its arguments have no canonical form.
pub(crate) fn call_digest(
    harness: &str,
    hook_server_identity_hash: &str,
    tool_name: &str,
    arguments: &Map<String, Value>,
) -> Option<String> {
    if [harness, hook_server_identity_hash, tool_name]
        .iter()
        .any(|part| part.trim().is_empty())
    {
        return None;
    }
    let call = json!({
        "harness": harness,
        "server_identity_hash": hook_server_identity_hash,
        "tool_name": tool_name,
        "arguments": arguments,
    });
    let bytes = guard_policy_snapshot::canonical_json_bytes(&call).ok()?;
    Some(guard_policy_snapshot::digest_bytes(&bytes))
}

/// The need for `call_digest`'s handoff.
pub(crate) fn need(call_digest: &str) -> Value {
    json!({ "kind": NEED_KIND, "call_digest": call_digest })
}

/// A handoff the hook records once a site grant allowed its call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Handoff {
    pub(crate) guard_home: PathBuf,
    pub(crate) call_digest: String,
    pub(crate) session_ref_digest: String,
}

impl Handoff {
    /// Records the handoff. A store that cannot be opened or written records nothing, and the
    /// relay then reviews the call as before.
    pub(crate) fn record(&self) {
        let Ok(connection) = Connection::open(self.guard_home.join(STORE_FILE_NAME)) else {
            return;
        };
        let _ = record_in(
            &connection,
            &self.call_digest,
            &self.session_ref_digest,
            now_unix(),
        );
    }
}

/// Writes the handoff in `connection`, dropping expired rows first so the table stays bounded.
pub(crate) fn record_in(
    connection: &Connection,
    call_digest: &str,
    session_ref_digest: &str,
    now_unix: i64,
) -> rusqlite::Result<()> {
    connection.busy_timeout(BUSY_TIMEOUT)?;
    connection.execute_batch(CREATE)?;
    connection.execute(
        "delete from guard_relay_session_handoffs where expires_unix <= ?1",
        params![now_unix],
    )?;
    connection.execute(
        "insert into guard_relay_session_handoffs (call_digest, session_ref_digest, expires_unix) \
         values (?1, ?2, ?3) on conflict (call_digest) do update set \
         session_ref_digest = excluded.session_ref_digest, expires_unix = excluded.expires_unix",
        params![call_digest, session_ref_digest, now_unix + HANDOFF_SECONDS],
    )?;
    Ok(())
}

/// The session a live handoff names for `call_digest`. Read only; a store without the table has
/// none.
pub(crate) fn handed_session(
    connection: &Connection,
    call_digest: &str,
    now_unix: i64,
) -> Option<String> {
    connection
        .query_row(
            "select 1 from sqlite_master where type = 'table' and name = ?1",
            params![TABLE],
            |_| Ok(()),
        )
        .optional()
        .ok()??;
    connection
        .query_row(
            "select session_ref_digest from guard_relay_session_handoffs \
             where call_digest = ?1 and expires_unix > ?2",
            params![call_digest, now_unix],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .ok()
        .flatten()
        .filter(|digest| crate::browser_session_schema::is_digest(digest))
}

/// The resident's answer to a handoff need, or `None` for any other need. The decision's read
/// snapshot is used when open, otherwise the store under `guard_home` is opened read only.
pub(crate) fn answer(
    connection: Option<&Connection>,
    guard_home: Option<&Path>,
    need: &Value,
) -> Option<Value> {
    if need.get("kind").and_then(Value::as_str) != Some(NEED_KIND) {
        return None;
    }
    let digest = need.get("call_digest").and_then(Value::as_str);
    let session = digest.and_then(|digest| match (connection, guard_home) {
        (Some(connection), _) => handed_session(connection, digest, now_unix()),
        (None, Some(home)) => {
            crate::local_store_read::open_read_only_cached(&home.join(STORE_FILE_NAME))
                .ok()
                .flatten()
                .and_then(|connection| handed_session(&connection, digest, now_unix()))
        }
        (None, None) => None,
    });
    Some(json!({ "session_ref_digest": session }))
}

/// Whether `need` is a handoff need, which only the resident answers.
pub(crate) fn is_need(need: &Value) -> bool {
    need.get("kind").and_then(Value::as_str) == Some(NEED_KIND)
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "relay_session_handoff_tests.rs"]
mod tests;
