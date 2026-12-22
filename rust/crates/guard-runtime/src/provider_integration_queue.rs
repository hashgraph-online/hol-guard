//! The provider lookup queue (PRD 6.7, BP-T122): how the decision path asks the worker for an
//! answer without waiting on it.
//!
//! The hook runs in its own process and may not call a provider or wait on the worker (BP-T124), so
//! it leaves a request here and decides on the cache it already has. The daemon's scheduler takes
//! the requests and runs the lookups off the decision path; the answer applies from the next action
//! on that subject.
//!
//! The provider tables hold digests only. A lookup has to send the origin itself, so a queued
//! request is kept apart from them, in `pending_provider_lookups`, and is short-lived:
//!
//! - Only a public origin is queued. One `origin_subject` refuses (loopback, private, `.local`,
//!   `.internal`, `.test`, single-label) is never written, so it can never be sent.
//! - The origin is stored in its canonical spelling and checked against the subject digest again
//!   when it is taken.
//! - A request is removed when the scheduler takes it, after [`QUEUED_LOOKUP_TTL_MS`], when its
//!   provider is disconnected and by the provider purge. At most [`MAX_QUEUED_LOOKUPS`] are kept;
//!   the oldest go first.
//! - One request per provider, capability and subject: asking again while one waits adds nothing.
//! - A script-integrity request (BP-T086) also keeps the page's script hashes, which the lookup
//!   sends as `page.script_hashes`. Its subject is the script set (`provider_script_set`), checked
//!   against the origin and hashes again when it is taken.

use guard_contracts::{
    provider_id_is_valid, sha256_hex_is_valid, ProviderCapabilityV1, ProviderSubjectV1,
};
use rusqlite::types::ValueRef;
use rusqlite::{params, Connection, OptionalExtension};

use crate::provider_integration_routes::origin_subject;
use crate::provider_integration_store::{
    in_write_savepoint, ProviderStoreError, ProviderStoreResult,
};
use crate::provider_script_set::{script_set, ScriptSet};

/// Requests kept at once; the oldest are dropped past this.
pub const MAX_QUEUED_LOOKUPS: i64 = 256;
/// A request older than this is dropped unsent: the action that asked for it is long decided.
pub const QUEUED_LOOKUP_TTL_MS: u64 = 5 * 60 * 1000;

const SCHEMA: &str = "create table if not exists pending_provider_lookups (
    provider_id text not null,
    capability text not null,
    subject_digest text not null,
    origin text not null,
    requested_at_ms integer not null,
    script_hashes text,
    primary key (provider_id, capability, subject_digest)
)";

/// One request taken from the queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedLookup {
    pub provider_id: String,
    pub capability: ProviderCapabilityV1,
    pub subject: ProviderSubjectV1,
    /// The canonical public origin `subject` is the digest of, or that the script set is on.
    pub origin: String,
    /// The canonical script hashes of a script-set request; empty for every other request.
    pub script_hashes: Vec<String>,
    pub requested_at_ms: u64,
}

/// Creates the queue table when absent, and adds the script hashes column to a table that
/// predates it.
pub fn ensure_lookup_queue_schema(connection: &Connection) -> ProviderStoreResult<()> {
    connection.execute_batch(SCHEMA)?;
    let has_scripts: bool = connection.query_row(
        "select exists(select 1 from pragma_table_info('pending_provider_lookups') \
         where name = 'script_hashes')",
        [],
        |row| row.get(0),
    )?;
    if !has_scripts {
        connection
            .execute_batch("alter table pending_provider_lookups add column script_hashes text")?;
    }
    Ok(())
}

fn ms(value: u64) -> ProviderStoreResult<i64> {
    i64::try_from(value).map_err(|_| ProviderStoreError::Invalid("time"))
}

/// Asks for a lookup of `origin`. Returns whether a new request was written: `false` for an origin
/// that may not be shared and for a request already waiting.
pub fn request_lookup(
    connection: &Connection,
    provider_id: &str,
    capability: ProviderCapabilityV1,
    origin: &str,
    now_ms: u64,
) -> ProviderStoreResult<bool> {
    if !provider_id_is_valid(provider_id) {
        return Err(ProviderStoreError::Invalid("provider_id"));
    }
    let Some((canonical, subject)) = origin_subject(origin) else {
        return Ok(false);
    };
    insert(
        connection,
        provider_id,
        capability,
        &subject,
        &canonical,
        None,
        now_ms,
    )
}

/// Asks for a `browser.script-integrity` lookup of `hashes` on `origin` (BP-T086). Returns whether
/// a new request was written: `false` for a set that may not be shared and for a request already
/// waiting.
pub fn request_script_lookup(
    connection: &Connection,
    provider_id: &str,
    origin: &str,
    hashes: &[String],
    now_ms: u64,
) -> ProviderStoreResult<bool> {
    if !provider_id_is_valid(provider_id) {
        return Err(ProviderStoreError::Invalid("provider_id"));
    }
    let Some(set) = script_set(origin, hashes) else {
        return Ok(false);
    };
    let hashes = serde_json::to_string(&set.hashes)
        .map_err(|_| ProviderStoreError::Invalid("script_hashes"))?;
    insert(
        connection,
        provider_id,
        ProviderCapabilityV1::ScriptIntegrity,
        &set.subject,
        &set.origin,
        Some(&hashes),
        now_ms,
    )
}

fn insert(
    connection: &Connection,
    provider_id: &str,
    capability: ProviderCapabilityV1,
    subject: &ProviderSubjectV1,
    origin: &str,
    script_hashes: Option<&str>,
    now_ms: u64,
) -> ProviderStoreResult<bool> {
    let now = ms(now_ms)?;
    let cutoff = ms(now_ms.saturating_sub(QUEUED_LOOKUP_TTL_MS))?;
    in_write_savepoint(connection, || {
        // An expired request must not absorb a fresh one for the same subject: the next pass
        // would drop it as expired and send nothing.
        expire(connection, cutoff)?;
        let added = connection.execute(
            "insert or ignore into pending_provider_lookups \
             (provider_id, capability, subject_digest, origin, requested_at_ms, script_hashes) \
             values (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                provider_id,
                capability.as_str(),
                subject.digest,
                origin,
                now,
                script_hashes
            ],
        )?;
        connection.execute(
            "delete from pending_provider_lookups where rowid not in \
             (select rowid from pending_provider_lookups \
              order by requested_at_ms desc, rowid desc limit ?1)",
            [MAX_QUEUED_LOOKUPS],
        )?;
        Ok(added == 1)
    })
}

/// Removes and returns up to `limit` requests, oldest first, after dropping expired ones. A row that
/// no longer reads as a public origin with a matching digest is dropped, never returned.
pub fn take_lookups(
    connection: &Connection,
    now_ms: u64,
    limit: usize,
) -> ProviderStoreResult<Vec<QueuedLookup>> {
    let cutoff = ms(now_ms.saturating_sub(QUEUED_LOOKUP_TTL_MS))?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    in_write_savepoint(connection, || {
        expire(connection, cutoff)?;
        let mut statement = connection.prepare(
            "select rowid, provider_id, capability, subject_digest, origin, requested_at_ms, \
             script_hashes from pending_provider_lookups order by requested_at_ms, rowid limit ?1",
        )?;
        // Columns are read without decoding: a row written with a non-text value or text that is
        // not UTF-8 is malformed and dropped below, not a decode error that fails every later pass.
        let rows: Vec<QueuedRow> = statement
            .query_map([limit], |row| {
                Ok((
                    row.get(0)?,
                    [
                        text_of(row.get_ref(1)?),
                        text_of(row.get_ref(2)?),
                        text_of(row.get_ref(3)?),
                        text_of(row.get_ref(4)?),
                    ],
                    match row.get_ref(5)? {
                        ValueRef::Integer(value) => Some(value),
                        _ => None,
                    },
                    match row.get_ref(6)? {
                        ValueRef::Null => Scripts::None,
                        value => text_of(value).map_or(Scripts::Malformed, Scripts::Set),
                    },
                ))
            })?
            .collect::<Result<_, _>>()?;
        let mut taken = Vec::with_capacity(rows.len());
        for (rowid, text, requested_at_ms, scripts) in rows {
            connection.execute(
                "delete from pending_provider_lookups where rowid = ?1",
                [rowid],
            )?;
            if let Some(lookup) = checked(text, requested_at_ms, scripts) {
                taken.push(lookup);
            }
        }
        Ok(taken)
    })
}

fn expire(connection: &Connection, cutoff: i64) -> rusqlite::Result<usize> {
    connection.execute(
        "delete from pending_provider_lookups where requested_at_ms < ?1",
        [cutoff],
    )
}

/// The column as UTF-8 text, or `None` for any other value.
fn text_of(value: ValueRef<'_>) -> Option<String> {
    match value {
        ValueRef::Text(bytes) => std::str::from_utf8(bytes).ok().map(str::to_owned),
        _ => None,
    }
}

/// A queued row's columns as read: rowid, the four text columns, the request time and scripts.
type QueuedRow = (i64, [Option<String>; 4], Option<i64>, Scripts);

/// A row's script hashes column.
enum Scripts {
    None,
    Set(String),
    Malformed,
}

fn checked(
    text: [Option<String>; 4],
    requested_at_ms: Option<i64>,
    scripts: Scripts,
) -> Option<QueuedLookup> {
    let [provider_id, capability, digest, origin] = text;
    let provider_id = provider_id?;
    let capability = capability?;
    let digest = digest?;
    let origin = origin?;
    let requested_at_ms = requested_at_ms?;
    let capability: ProviderCapabilityV1 =
        serde_json::from_value(serde_json::Value::String(capability)).ok()?;
    let (canonical, subject, script_hashes) = match scripts {
        Scripts::None => {
            let (canonical, subject) = origin_subject(&origin)?;
            (canonical, subject, Vec::new())
        }
        // Only a script-integrity request carries a set, and it must be exactly the canonical set
        // its digest was taken over.
        Scripts::Set(text) if capability == ProviderCapabilityV1::ScriptIntegrity => {
            let hashes: Vec<String> = serde_json::from_str(&text).ok()?;
            let ScriptSet {
                origin: canonical,
                hashes: canonical_hashes,
                subject,
            } = script_set(&origin, &hashes)?;
            (canonical_hashes == hashes).then_some(())?;
            (canonical, subject, canonical_hashes)
        }
        Scripts::Set(_) | Scripts::Malformed => return None,
    };
    let matches = provider_id_is_valid(&provider_id)
        && sha256_hex_is_valid(&digest)
        && subject.digest == digest
        && canonical == origin;
    matches.then(|| QueuedLookup {
        provider_id,
        capability,
        subject,
        origin: canonical,
        script_hashes,
        requested_at_ms: u64::try_from(requested_at_ms).unwrap_or(0),
    })
}

/// Whether any request waits. A store with no queue table has none. Reads only, so the daemon can
/// look without taking the storage gate.
pub fn has_queued_lookups(connection: &Connection) -> ProviderStoreResult<bool> {
    if !queue_table_exists(connection)? {
        return Ok(false);
    }
    Ok(connection.query_row(
        "select exists(select 1 from pending_provider_lookups)",
        [],
        |row| row.get(0),
    )?)
}

/// Whether an unexpired request for this provider, capability and subject still waits for the
/// worker. Reads only; a store with no queue table has none.
pub fn lookup_is_queued(
    connection: &Connection,
    provider_id: &str,
    capability: ProviderCapabilityV1,
    subject_digest: &str,
    now_ms: u64,
) -> ProviderStoreResult<bool> {
    if !queue_table_exists(connection)? {
        return Ok(false);
    }
    let cutoff = ms(now_ms.saturating_sub(QUEUED_LOOKUP_TTL_MS))?;
    Ok(connection.query_row(
        "select exists(select 1 from pending_provider_lookups \
         where provider_id = ?1 and capability = ?2 and subject_digest = ?3 \
         and requested_at_ms >= ?4)",
        params![provider_id, capability.as_str(), subject_digest, cutoff],
        |row| row.get(0),
    )?)
}

fn queue_table_exists(connection: &Connection) -> ProviderStoreResult<bool> {
    Ok(connection
        .query_row(
            "select 1 from sqlite_master where type = 'table' and name = 'pending_provider_lookups'",
            [],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// Drops every request for `provider_id` (disconnect), or every request when `None` (purge). A
/// store with no queue table has nothing to drop.
pub fn forget_queued_lookups(
    connection: &Connection,
    provider_id: Option<&str>,
) -> ProviderStoreResult<usize> {
    if !queue_table_exists(connection)? {
        return Ok(0);
    }
    Ok(match provider_id {
        Some(provider_id) => connection.execute(
            "delete from pending_provider_lookups where provider_id = ?1",
            [provider_id],
        )?,
        None => connection.execute("delete from pending_provider_lookups", [])?,
    })
}

#[cfg(test)]
#[path = "provider_integration_queue_tests.rs"]
mod tests;
