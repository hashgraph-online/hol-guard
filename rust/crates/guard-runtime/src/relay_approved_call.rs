//! A browser MCP call the user approved on the hook's card, handed to Guard's relay for the same
//! call.
//!
//! Codex and Cursor run a browser server inside Guard's relay, so one call meets two gates: the
//! harness hook first, then the relay. An Allow once or an exact Always allow is saved under the
//! hook's own identity for the call (`{harness}:native-pretool:{tool}` and the exact-action token
//! the hook derives from its payload). The relay sees only the MCP stream and looks its saved
//! decisions up under the server's identity, so it never found the approval the hook had just
//! honored, reviewed the call again, and its queue route could not ask. The agent got an MCP
//! error for a call the user had approved, which broke the approval invariant
//! (`docs/guard/approval-invariant.md`).
//!
//! When the hook allows a call on a relayed launch because of the user's saved exact allow or a
//! spent Allow once, it records a short-lived row: the digest of the exact call (harness, the
//! hook's server identity, tool and arguments, as `relay_session_handoff::call_digest` computes
//! it). The relay asks for the row when it would otherwise review the same call, and a live row
//! lets that one call through.
//!
//! The row is bound tightly:
//!
//! - it names one exact call, so changed arguments, another tool or another server never match;
//! - it lives for [`HANDOFF_SECONDS`], since the relay decides the call right after the hook;
//! - the first relay decision that asks spends it, so a repeat of the same call, from any relay,
//!   is reviewed again unless the user approves it again;
//! - the relay never lifts a block, a site deny, a saved block or a provider floor with it, only a
//!   review the hook already settled with the user's approval.
//!
//! Only the resident writes and claims rows, under the Guard home store the hook and the relay
//! already trust for saved decisions. Each row carries a MAC under the policy-integrity key the
//! resident's vault holds, the key saved decisions are signed with, so a row another process
//! inserts or edits never verifies and the relay reviews the call as before.

use std::path::{Path, PathBuf};
use std::time::Duration;

use hmac::{Hmac, Mac};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde_json::{json, Value};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::encrypted_secret_store::EncryptedFileSecretStore;
use crate::hook_evidence_store_gate::hold_storage_gate;
use crate::local_store_read::STORE_FILE_NAME;

/// How long an approved-call row stays live.
pub(crate) const HANDOFF_SECONDS: i64 = 60;
/// The need a relay decision asks for a call's approval with.
pub(crate) const NEED_KIND: &str = "relay_approved_call";
const BUSY_TIMEOUT: Duration = Duration::from_millis(250);
const TABLE: &str = "guard_relay_approved_calls";
const CREATE: &str = "create table if not exists guard_relay_approved_calls (
    call_digest text not null,
    server_identity_hash text not null,
    expires_unix integer not null,
    claimed_by text,
    row_mac text not null,
    primary key (call_digest, server_identity_hash)
)";
const MAC_DOMAIN: &[u8] = b"hol-guard:relay-approved-call:v1";

/// The need for `call_digest`'s approval, asked by the relay whose session is `relay_session`.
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

/// Whether `need` is an approved-call need, which only the resident answers.
pub(crate) fn is_need(need: &Value) -> bool {
    need.get("kind").and_then(Value::as_str) == Some(NEED_KIND)
}

/// An approved call the hook records once the user's approval allowed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Approved {
    pub(crate) guard_home: PathBuf,
    pub(crate) call_digest: String,
    pub(crate) server_identity_hash: String,
}

impl Approved {
    /// Records the row. A store that cannot be opened or written, or a vault with no integrity
    /// key, records nothing, and the relay then reviews the call as before.
    pub(crate) fn record(&self) {
        let Some(key) = resident_key(&self.guard_home) else {
            return;
        };
        let Ok(_gate) = hold_storage_gate(&self.guard_home, Duration::ZERO) else {
            return;
        };
        let Ok(connection) = Connection::open(self.guard_home.join(STORE_FILE_NAME)) else {
            return;
        };
        if connection.busy_timeout(BUSY_TIMEOUT).is_ok() {
            let _ = record_in(&connection, self, now_unix(), &key);
        }
    }
}

/// Writes the row in `connection`, dropping expired rows first so the table stays bounded. A new
/// approval of the same call replaces the old row and is unclaimed.
pub(crate) fn record_in(
    connection: &Connection,
    approved: &Approved,
    now_unix: i64,
    key: &[u8],
) -> rusqlite::Result<()> {
    let expires = now_unix + HANDOFF_SECONDS;
    let row_mac = row_mac(
        key,
        &approved.call_digest,
        &approved.server_identity_hash,
        expires,
    );
    // One write lock for the whole record: each autocommit statement would
    // wait for the lock on its own, so a busy store could hold the hook for
    // several busy timeouts after its Allow once was spent, past the answer
    // deadline the spend left room for (`hook_direct_saved_consume`).
    // A caller that already holds a transaction (a relayed browser admission)
    // keeps it: the row joins it through a savepoint and commits with it.
    if !connection.is_autocommit() {
        connection.execute_batch("savepoint relay_approved_call")?;
        return match write_row(connection, approved, now_unix, expires, &row_mac) {
            Ok(()) => connection.execute_batch("release relay_approved_call"),
            Err(error) => {
                let _ = connection
                    .execute_batch("rollback to relay_approved_call; release relay_approved_call");
                Err(error)
            }
        };
    }
    connection.execute_batch("begin immediate")?;
    let written = write_row(connection, approved, now_unix, expires, &row_mac);
    match written {
        Ok(()) => connection.execute_batch("commit"),
        Err(error) => {
            let _ = connection.execute_batch("rollback");
            Err(error)
        }
    }
}

fn write_row(
    connection: &Connection,
    approved: &Approved,
    now_unix: i64,
    expires: i64,
    row_mac: &str,
) -> rusqlite::Result<()> {
    connection.execute_batch(CREATE)?;
    connection.execute(
        "delete from guard_relay_approved_calls where expires_unix <= ?1",
        params![now_unix],
    )?;
    connection.execute(
        "insert or replace into guard_relay_approved_calls \
         (call_digest, server_identity_hash, expires_unix, claimed_by, row_mac) \
         values (?1, ?2, ?3, null, ?4)",
        params![
            approved.call_digest,
            approved.server_identity_hash,
            expires,
            row_mac
        ],
    )?;
    Ok(())
}

/// Spends the live row for `call` and `server` for `relay`, once. A row already spent, an expired
/// row, a row whose MAC does not verify under `key`, or no row answers `false`, so one approval
/// lets one relayed call through. One relay decision asks once: its rounds carry the answer
/// forward as an observation.
pub(crate) fn claim_in(
    connection: &Connection,
    call: &str,
    relay: &str,
    server: &str,
    now_unix: i64,
    key: &[u8],
) -> rusqlite::Result<bool> {
    let row: Option<(i64, String)> = connection
        .query_row(
            "select expires_unix, row_mac from guard_relay_approved_calls where call_digest = ?1 \
             and server_identity_hash = ?2 and claimed_by is null and expires_unix > ?3",
            params![call, server, now_unix],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((expires, mac)) = row else {
        return Ok(false);
    };
    if !mac_verifies(key, call, server, expires, &mac) {
        return Ok(false);
    }
    Ok(connection.execute(
        "update guard_relay_approved_calls set claimed_by = ?3 where call_digest = ?1 \
         and server_identity_hash = ?2 and claimed_by is null and expires_unix = ?4 \
         and row_mac = ?5",
        params![call, server, relay, expires, mac],
    )? == 1)
}

/// The row's MAC: HMAC-SHA256 under `key` over the domain, the call, the server and the expiry.
fn row_mac(key: &[u8], call: &str, server: &str, expires: i64) -> String {
    hex::encode(mac_for(key, call, server, expires).finalize().into_bytes())
}

fn mac_verifies(key: &[u8], call: &str, server: &str, expires: i64, mac: &str) -> bool {
    hex::decode(mac).is_ok_and(|tag| {
        mac_for(key, call, server, expires)
            .verify_slice(&tag)
            .is_ok()
    })
}

fn mac_for(key: &[u8], call: &str, server: &str, expires: i64) -> Hmac<Sha256> {
    let mut mac = <Hmac<Sha256>>::new_from_slice(key).expect("hmac accepts any key length");
    for part in [MAC_DOMAIN, call.as_bytes(), server.as_bytes()] {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    mac.update(&expires.to_be_bytes());
    mac
}

/// The policy-integrity key the resident's vault holds for `guard_home`, or `None` with no home
/// or no stored key.
fn resident_key(guard_home: &Path) -> Option<Zeroizing<Vec<u8>>> {
    let home = crate::grok_executable_paths::strip_verbatim(guard_home.canonicalize().ok()?);
    let mut secrets = EncryptedFileSecretStore::new(&home);
    crate::policy_integrity_resolver::policy_integrity_secret_material(&mut secrets, &home)
        .map(|material| Zeroizing::new(material.raw_key.to_vec()))
}

/// The resident's answer to an approved-call need, or `None` for any other need. It claims the row
/// in the store under `guard_home`, which it never creates; with no store, no table, or a need that
/// names no call, relay or server, the call was not approved.
pub(crate) fn answer(guard_home: Option<&Path>, need: &Value) -> Option<Value> {
    if !is_need(need) {
        return None;
    }
    let text = |key| {
        need.get(key)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
    };
    let approved = match (
        guard_home,
        text("call_digest"),
        text("relay_session"),
        text("server_identity_hash"),
    ) {
        (Some(home), Some(call), Some(relay), Some(server)) => {
            resident_key(home).is_some_and(|key| {
                Connection::open_with_flags(
                    home.join(STORE_FILE_NAME),
                    OpenFlags::SQLITE_OPEN_READ_WRITE,
                )
                .ok()
                .filter(|connection| connection.busy_timeout(BUSY_TIMEOUT).is_ok())
                .is_some_and(|connection| {
                    has_table(&connection)
                        && claim_in(&connection, call, relay, server, now_unix(), &key)
                            .unwrap_or(false)
                })
            })
        }
        _ => false,
    };
    Some(json!({ "approved": approved }))
}

/// Records the approved call a live decision admitted, from the admission evidence the resident
/// writes: the Codex bridge releases a call the user approved while its hook waited, and that
/// call meets the relay next just as a hook-allowed one does. `args` carries the accepted status,
/// the harness and `relay_call` (the reviewed hook payload with the launch's workspace and home);
/// anything else records nothing.
///
/// An accepted status here does not say why the hook allowed the call: the hook also answers
/// `accepted` when it leaves a read that names no page to the relay, which then checks the open
/// page itself (`hook_direct_site_grant_relay::relay_decides`). A row for such a read would let it
/// through on a page no grant covers, so `approved_call_admitted` records none for it. The hook's
/// own exact-approval path (`hook_direct_saved_decision::hand_approval_to_relay`) still hands an
/// exact allow or a spent Allow once of such a read to the relay.
pub(crate) fn record_admitted(
    connection: &Connection,
    guard_home: &str,
    args: &serde_json::Map<String, Value>,
) -> rusqlite::Result<()> {
    if !crate::native_admitted_call::accepted(args.get("approval_reuse_status")) {
        return Ok(());
    }
    let (Some(harness), Some(Value::Object(relay_call))) = (
        args.get("harness").and_then(Value::as_str),
        args.get("relay_call"),
    ) else {
        return Ok(());
    };
    let Some(Value::Object(payload)) = relay_call.get("payload") else {
        return Ok(());
    };
    let text = |key| relay_call.get(key).and_then(Value::as_str);
    let launch = crate::hook_direct::saved_decision::review_request::browser::HookLaunch {
        workspace: text("workspace"),
        home_dir: text("home_dir"),
    };
    let approved = crate::hook_direct::saved_decision::site_grant::relay::approved_call_admitted(
        harness, payload, guard_home, launch,
    );
    match (approved, resident_key(Path::new(guard_home))) {
        (Some(approved), Some(key)) => record_in(connection, &approved, now_unix(), &key),
        _ => Ok(()),
    }
}

fn has_table(connection: &Connection) -> bool {
    connection
        .query_row(
            "select 1 from sqlite_master where type = 'table' and name = ?1",
            params![TABLE],
            |_| Ok(()),
        )
        .optional()
        .ok()
        .flatten()
        .is_some()
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Stores a policy-integrity key in the vault the resident reads for `home`, as Python's
/// encrypted-file store writes it.
#[cfg(test)]
pub(crate) fn seed_resident_key(home: &Path) {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let home = crate::grok_executable_paths::strip_verbatim(home.canonicalize().unwrap());
    let key_ref = crate::policy_integrity_resolver::build_scoped_secret_ref(
        crate::policy_integrity_resolver::POLICY_INTEGRITY_KEY_REF,
        &home,
    );
    EncryptedFileSecretStore::new(&home)
        .set_secret(&key_ref, &Base64UrlUnpadded::encode_string(&[7_u8; 32]))
        .unwrap();
}

#[cfg(test)]
#[path = "relay_approved_call_tests.rs"]
mod tests;
