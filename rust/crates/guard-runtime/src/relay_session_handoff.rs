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
//!
//! A row is also bound to one relay. The first relay that reads it claims it, and no other relay
//! can read it after that. Rows are kept per call and session, so two sessions that make the
//! same call each keep their own row; a relay not yet paired that finds more than one live row for
//! its call cannot tell which is its own and takes none. The claim pairs the relay's own session
//! (`noise_session`, random per relay process) with the harness session for that server, so one relay serves one harness
//! session and one harness session's calls to a server go to one relay. Another session's relay
//! that sends the identical call therefore gets nothing once the pairing exists, and a relay that
//! loses the race for a row only reviews its call again.
//!
//! A pairing is also the proof that a relay is really on the session's path to that server. The
//! harness settings cannot say so: after an install they name the relay, while a harness not yet
//! restarted still runs the driver directly. The hook therefore also records a row for a browser
//! call the policy allowed on its own, until the session is paired, and the relay claims it when it
//! decides the same call ([`pair_allowed`]). Only a paired session's click or typing is left to
//! the relay ([`paired`]).

use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde_json::{json, Map, Value};

use crate::hook_evidence_store_gate::hold_storage_gate;
use crate::local_store_read::STORE_FILE_NAME;

/// How long a handoff stays live. The relay decides the call right after the hook allows it.
pub(crate) const HANDOFF_SECONDS: i64 = 60;
/// The need a relay decision asks for a call's handoff with.
pub(crate) const NEED_KIND: &str = "relay_session_handoff";
/// How long a relay stays paired with the harness session it first claimed a handoff for.
pub(crate) const PAIR_SECONDS: i64 = 12 * 60 * 60;
const BUSY_TIMEOUT: Duration = Duration::from_millis(250);
/// How long the hook waits for the storage gate. Upkeep holds it for moments, and a handoff that is
/// not written leaves the relay without its session for the call.
const GATE_WAIT: Duration = Duration::from_millis(100);
const CREATE: &str = "create table if not exists guard_relay_session_handoffs (
    call_digest text not null,
    session_ref_digest text not null,
    server_identity_hash text not null,
    expires_unix integer not null,
    claimed_by text,
    primary key (call_digest, session_ref_digest)
);
create table if not exists guard_relay_session_pairs (
    relay_session text not null,
    session_ref_digest text not null,
    server_identity_hash text not null,
    expires_unix integer not null,
    primary key (relay_session, server_identity_hash)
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

/// The need for `call_digest`'s handoff, asked by the relay whose session is `relay_session` for a
/// call to the server the hook names `hook_server_identity_hash`.
pub(crate) fn need(
    call_digest: &str,
    relay_session: &str,
    hook_server_identity_hash: &str,
) -> Value {
    json!({
        "kind": NEED_KIND,
        "call_digest": call_digest,
        "relay_session": relay_session,
        "server_identity_hash": hook_server_identity_hash,
    })
}

/// A handoff the hook records once a site grant allowed its call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Handoff {
    pub(crate) guard_home: PathBuf,
    pub(crate) call_digest: String,
    pub(crate) session_ref_digest: String,
    pub(crate) server_identity_hash: String,
}

impl Handoff {
    /// Records the handoff. A store that cannot be opened or written records nothing, and the
    /// relay then reviews the call as before.
    pub(crate) fn record(&self) {
        let Ok(_gate) = hold_storage_gate(&self.guard_home, GATE_WAIT) else {
            return;
        };
        let Ok(connection) = Connection::open(self.guard_home.join(STORE_FILE_NAME)) else {
            return;
        };
        let _ = record_in(&connection, self, now_unix());
    }
}

/// Writes the handoff in `connection`, dropping expired rows first so the tables stay bounded.
/// A new handoff for a call and session replaces the old one and is unclaimed.
pub(crate) fn record_in(
    connection: &Connection,
    handoff: &Handoff,
    now_unix: i64,
) -> rusqlite::Result<()> {
    connection.busy_timeout(BUSY_TIMEOUT)?;
    connection.execute_batch(CREATE)?;
    connection.execute(
        "delete from guard_relay_session_handoffs where expires_unix <= ?1",
        params![now_unix],
    )?;
    connection.execute(
        "delete from guard_relay_session_pairs where expires_unix <= ?1",
        params![now_unix],
    )?;
    connection.execute(
        "insert or replace into guard_relay_session_handoffs \
         (call_digest, session_ref_digest, server_identity_hash, expires_unix, claimed_by) \
         values (?1, ?2, ?3, ?4, null)",
        params![
            handoff.call_digest,
            handoff.session_ref_digest,
            handoff.server_identity_hash,
            now_unix + HANDOFF_SECONDS
        ],
    )?;
    Ok(())
}

/// The session the one live handoff for `call_digest` names, claimed or not, or `None` when no
/// row or more than one is live. Read only; the tests read the store through it.
#[cfg(test)]
pub(crate) fn handed_session(
    connection: &Connection,
    call_digest: &str,
    now_unix: i64,
) -> Option<String> {
    let rows = live_rows(connection, call_digest, now_unix).ok()?;
    match rows.as_slice() {
        [row] if crate::browser_session_schema::is_digest(&row.session) => {
            Some(row.session.clone())
        }
        _ => None,
    }
}

struct Row {
    session: String,
    server: String,
    claimed_by: Option<String>,
}

fn live_rows(connection: &Connection, call: &str, now_unix: i64) -> rusqlite::Result<Vec<Row>> {
    let mut statement = connection.prepare(
        "select session_ref_digest, server_identity_hash, claimed_by \
         from guard_relay_session_handoffs where call_digest = ?1 and expires_unix > ?2",
    )?;
    let rows = statement.query_map(params![call, now_unix], |row| {
        Ok(Row {
            session: row.get(0)?,
            server: row.get(1)?,
            claimed_by: row.get(2)?,
        })
    })?;
    rows.collect()
}

/// Claims the live handoff for `call` for `relay`, and returns its session when the claim holds.
///
/// The rows considered are those for the server the relay asks for that are unclaimed or already
/// this relay's; a relay paired with a session considers only that session's row. Exactly one
/// such row must remain, its session must not go to another relay for that server, and its
/// session must be a digest. A claim pairs the relay with the session. Anything else claims
/// nothing.
pub(crate) fn claim_in(
    connection: &mut Connection,
    call: &str,
    relay: &str,
    server: &str,
    now_unix: i64,
) -> rusqlite::Result<Option<String>> {
    connection.busy_timeout(BUSY_TIMEOUT)?;
    // A relay asking again in a later round of the same decision reads its own claim without a
    // write, so a caller that already holds the store's write lock never waits on it.
    if let Some(session) = own_claim(connection, call, relay, server, now_unix)? {
        return Ok(Some(session));
    }
    let tx = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let paired: Option<String> = tx
        .query_row(
            "select session_ref_digest from guard_relay_session_pairs \
             where relay_session = ?1 and server_identity_hash = ?2 and expires_unix > ?3",
            params![relay, server, now_unix],
            |row| row.get(0),
        )
        .optional()?;
    let mut rows = live_rows(&tx, call, now_unix)?;
    rows.retain(|row| {
        row.server == server
            && row.claimed_by.as_deref().is_none_or(|owner| owner == relay)
            && paired
                .as_deref()
                .is_none_or(|session| session == row.session)
    });
    let [Row { session, .. }] = rows.as_slice() else {
        return Ok(None);
    };
    let session = session.clone();
    // The session's calls to this server already go to another relay.
    let elsewhere = tx
        .query_row(
            "select 1 from guard_relay_session_pairs where expires_unix > ?4 and \
             relay_session <> ?1 and server_identity_hash = ?2 and session_ref_digest = ?3",
            params![relay, server, session, now_unix],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if elsewhere || !crate::browser_session_schema::is_digest(&session) {
        return Ok(None);
    }
    tx.execute(
        "update guard_relay_session_handoffs set claimed_by = ?3 \
         where call_digest = ?1 and session_ref_digest = ?2",
        params![call, session, relay],
    )?;
    tx.execute(
        "insert or replace into guard_relay_session_pairs \
         (relay_session, session_ref_digest, server_identity_hash, expires_unix) \
         values (?1, ?2, ?3, ?4)",
        params![relay, session, server, now_unix + PAIR_SECONDS],
    )?;
    tx.commit()?;
    Ok(Some(session))
}

/// The session of the one live row for `call` and `server` that `relay` already claimed.
fn own_claim(
    connection: &Connection,
    call: &str,
    relay: &str,
    server: &str,
    now_unix: i64,
) -> rusqlite::Result<Option<String>> {
    let rows = live_rows(connection, call, now_unix)?;
    let mut own = rows
        .iter()
        .filter(|row| row.server == server && row.claimed_by.as_deref() == Some(relay));
    Ok(match (own.next(), own.next()) {
        (Some(row), None) if crate::browser_session_schema::is_digest(&row.session) => {
            Some(row.session.clone())
        }
        _ => None,
    })
}

/// The resident's answer to a handoff need, or `None` for any other need. It claims the handoff
/// in the store under `guard_home`, which it never creates; with no store, or a need that names no
/// call, relay or server, it hands over nothing.
pub(crate) fn answer(guard_home: Option<&Path>, need: &Value) -> Option<Value> {
    if !is_need(need) {
        return None;
    }
    let text = |key| {
        need.get(key)
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
    };
    let session = match (
        guard_home,
        text("call_digest"),
        text("relay_session"),
        text("server_identity_hash"),
    ) {
        (Some(home), Some(call), Some(relay), Some(server)) => Connection::open_with_flags(
            home.join(STORE_FILE_NAME),
            OpenFlags::SQLITE_OPEN_READ_WRITE,
        )
        .ok()
        .and_then(|mut connection| {
            has_table(&connection)
                .then(|| claim_in(&mut connection, call, relay, server, now_unix()).ok())
                .flatten()
                .flatten()
        }),
        _ => None,
    };
    Some(json!({ "session_ref_digest": session }))
}

/// Whether a relay for `server` claimed a call of the harness `session`, so that session's calls to
/// the server do pass a relay. An unreadable store reads as not paired.
pub(crate) fn paired(guard_home: &Path, session: &str, server: &str) -> bool {
    let store = guard_home.join(STORE_FILE_NAME);
    let Ok(Some(connection)) = crate::local_store_read::open_read_only_cached(&store) else {
        return false;
    };
    has_table(&connection) && paired_in(&connection, session, server, now_unix())
}

fn paired_in(connection: &Connection, session: &str, server: &str, now_unix: i64) -> bool {
    connection
        .query_row(
            "select 1 from guard_relay_session_pairs where session_ref_digest = ?1 \
             and server_identity_hash = ?2 and expires_unix > ?3 limit 1",
            params![session, server, now_unix],
            |_| Ok(()),
        )
        .optional()
        .is_ok_and(|row| row.is_some())
}

/// Pairs `relay` through the row the hook recorded for a `call` the policy allowed. With no live
/// row, as on every call once the session is paired, it only reads.
pub(crate) fn pair_allowed(guard_home: &Path, call: &str, relay: &str, server: &str) {
    let Ok(mut connection) = Connection::open_with_flags(
        guard_home.join(STORE_FILE_NAME),
        OpenFlags::SQLITE_OPEN_READ_WRITE,
    ) else {
        return;
    };
    let now = now_unix();
    if has_table(&connection)
        && live_rows(&connection, call, now).is_ok_and(|rows| !rows.is_empty())
    {
        let _ = claim_in(&mut connection, call, relay, server, now);
    }
}

fn has_table(connection: &Connection) -> bool {
    connection
        .query_row(
            "select 1 from sqlite_master where type = 'table' and name = 'guard_relay_session_pairs'",
            [],
            |_| Ok(()),
        )
        .optional()
        .ok()
        .flatten()
        .is_some()
}

/// Whether the relay session `relay` is paired with a harness session.
pub(crate) fn relay_paired(connection: &Connection, relay: &str) -> bool {
    has_table(connection)
        && connection
            .query_row(
                "select 1 from guard_relay_session_pairs where relay_session = ?1 limit 1",
                params![relay],
                |_| Ok(()),
            )
            .optional()
            .is_ok_and(|row| row.is_some())
}

/// Removes the pairs of a relay that has ended, so the hook no longer leaves calls to it and the
/// harness session can pair with the relay that replaces it.
pub(crate) fn unpair(connection: &Connection, relay: &str) -> rusqlite::Result<()> {
    if has_table(connection) {
        connection.execute(
            "delete from guard_relay_session_pairs where relay_session = ?1",
            params![relay],
        )?;
    }
    Ok(())
}

/// The harness sessions `relay` serves that no other live relay serves, as their digests.
pub(crate) fn served_alone(connection: &Connection, relay: &str) -> rusqlite::Result<Vec<String>> {
    if !has_table(connection) {
        return Ok(Vec::new());
    }
    let mut statement = connection.prepare(
        "select distinct session_ref_digest from guard_relay_session_pairs as own \
         where relay_session = ?1 and not exists \
         (select 1 from guard_relay_session_pairs as other \
          where other.session_ref_digest = own.session_ref_digest \
          and other.relay_session <> ?1 and other.expires_unix > ?2)",
    )?;
    let rows = statement.query_map(params![relay, now_unix()], |row| row.get(0))?;
    rows.collect()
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
