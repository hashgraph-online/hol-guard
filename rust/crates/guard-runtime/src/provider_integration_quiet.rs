//! Quieted provider reasons (BP-T177, PRD 6.12): the resident's store behind the override ledger.
//!
//! The allow-throughs the ledger counts are the provider-caused reviews the user allowed, which the
//! noise record already marks (`allowed_at_ms`, BP-T182). This table holds only what the person
//! chose: each provider reason code they quieted, and when they undid one. An undo restarts the
//! count, so allows from before it never bring the offer back.
//!
//! The rules stay in [`OverrideLedger`]: this module rebuilds it from the store for each question,
//! so an offer, an accept and the quieted list follow the same threshold, window and refusals.
//!
//! What a row may hold: a provider id, a declared reason code and a time. Never a URL, a subject
//! or anything the provider said. Disconnect and the provider purge drop the rows together with the
//! noise record. The table is named outside the `provider_` prefix the provider schema check owns.

use std::collections::{BTreeMap, BTreeSet};

use guard_contracts::{provider_id_is_valid, provider_reason_code_is_valid, ProviderEffectLevelV1};
use guard_provider_integrations::overrides::{OverrideLedger, OverrideRefusal};
use rusqlite::{params, Connection, OptionalExtension};

use crate::provider_integration_store::{
    in_write_savepoint, ProviderStoreError, ProviderStoreResult,
};

const TABLE: &str = "quieted_provider_reasons";
const SCHEMA: &str = "create table if not exists quieted_provider_reasons (
    provider_id text not null,
    reason_code text not null,
    quieted integer not null check (quieted in (0, 1)),
    since_ms integer not null,
    primary key (provider_id, reason_code)
)";

/// Creates the quieted-reasons table when absent.
pub fn ensure_provider_quiet_schema(connection: &Connection) -> ProviderStoreResult<()> {
    Ok(connection.execute_batch(SCHEMA)?)
}

pub(crate) fn table_exists(connection: &Connection, table: &str) -> ProviderStoreResult<bool> {
    Ok(connection
        .query_row(
            "select 1 from sqlite_master where type = 'table' and name = ?1",
            [table],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

fn ms(value: u64) -> ProviderStoreResult<i64> {
    i64::try_from(value).map_err(|_| ProviderStoreError::Invalid("time"))
}

fn stored_ms(value: i64, column: &str) -> ProviderStoreResult<u64> {
    let schema = || ProviderStoreError::Schema(format!("row:{column}"));
    u64::try_from(value).map_err(|_| schema())
}

fn check(provider_id: &str, reason_code: Option<&str>) -> ProviderStoreResult<()> {
    if !provider_id_is_valid(provider_id) {
        return Err(ProviderStoreError::Invalid("provider_id"));
    }
    if reason_code.is_some_and(|code| !provider_reason_code_is_valid(code)) {
        return Err(ProviderStoreError::Invalid("reason_code"));
    }
    Ok(())
}

/// The provider's ledger as the store holds it, and every reason code an allow-through counted for.
fn load_ledger(
    connection: &Connection,
    provider_id: &str,
    now_ms: u64,
) -> ProviderStoreResult<(OverrideLedger, BTreeSet<String>)> {
    let mut ledger = OverrideLedger::new();
    let mut restarted: BTreeMap<String, u64> = BTreeMap::new();
    if table_exists(connection, TABLE)? {
        let mut statement = connection.prepare(
            "select reason_code, quieted, since_ms from quieted_provider_reasons \
             where provider_id = ?1",
        )?;
        let mut rows = statement.query([provider_id])?;
        while let Some(row) = rows.next()? {
            let code: String = row.get(0)?;
            let quieted: i64 = row.get(1)?;
            if quieted == 1 {
                ledger.restore_quieted(provider_id, &code);
            } else {
                restarted.insert(code, stored_ms(row.get(2)?, "since_ms")?);
            }
        }
    }
    let mut counted = BTreeSet::new();
    if !table_exists(connection, "recent_provider_effects")? {
        return Ok((ledger, counted));
    }
    let mut statement = connection.prepare(
        "select reason_codes, allowed_at_ms from recent_provider_effects \
         where provider_id = ?1 and effect = 'review' and allowed_at_ms is not null \
         and allowed_at_ms <= ?2 order by allowed_at_ms, rowid",
    )?;
    let mut rows = statement.query(params![provider_id, ms(now_ms)?])?;
    while let Some(row) = rows.next()? {
        let codes: String = row.get(0)?;
        let allowed_at = stored_ms(row.get(1)?, "allowed_at_ms")?;
        for code in codes.split(',').filter(|code| !code.is_empty()) {
            if !provider_reason_code_is_valid(code) {
                return Err(ProviderStoreError::Schema("row:reason_codes".to_owned()));
            }
            let since = restarted.get(code);
            if since.is_some_and(|since| allowed_at <= *since) {
                continue;
            }
            ledger.record_allow_through(provider_id, code, allowed_at);
            counted.insert(code.to_owned());
        }
    }
    Ok((ledger, counted))
}

/// The reason codes the card offers to stop asking about: three allow-throughs of the provider
/// and reason in seven days, not already quieted. Sorted.
pub fn quiet_offers(
    connection: &Connection,
    provider_id: &str,
    now_ms: u64,
) -> ProviderStoreResult<Vec<String>> {
    check(provider_id, None)?;
    let (ledger, counted) = load_ledger(connection, provider_id, now_ms)?;
    Ok(counted
        .into_iter()
        .filter(|code| ledger.offers_quiet(provider_id, code, now_ms))
        .collect())
}

/// Every reason code the person quieted for the provider, for the Integrations page list. Sorted.
pub fn quieted_reasons(
    connection: &Connection,
    provider_id: &str,
) -> ProviderStoreResult<Vec<String>> {
    check(provider_id, None)?;
    if !table_exists(connection, TABLE)? {
        return Ok(Vec::new());
    }
    let mut statement = connection.prepare(
        "select reason_code from quieted_provider_reasons \
         where provider_id = ?1 and quieted = 1 order by reason_code",
    )?;
    let codes = statement
        .query_map([provider_id], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(codes)
}

/// The local effect level a signal with these reason codes runs under: `observe` when the person
/// quieted every one of them for the provider, otherwise `configured`. Managed policy composes on top
/// of this, so a managed floor still holds for a quieted reason.
pub fn quieted_effect_level(
    connection: &Connection,
    provider_id: &str,
    reason_codes: &[String],
    configured: ProviderEffectLevelV1,
) -> ProviderStoreResult<ProviderEffectLevelV1> {
    if reason_codes.is_empty() {
        return Ok(configured);
    }
    let mut ledger = OverrideLedger::new();
    for code in quieted_reasons(connection, provider_id)? {
        ledger.restore_quieted(provider_id, &code);
    }
    let codes: Vec<&str> = reason_codes.iter().map(String::as_str).collect();
    Ok(ledger.effect_level(provider_id, &codes, configured))
}

/// The person accepted the offer. Refused, writing nothing, unless the offer is showing now.
pub fn accept_quiet(
    connection: &Connection,
    provider_id: &str,
    reason_code: &str,
    now_ms: u64,
) -> ProviderStoreResult<Result<(), OverrideRefusal>> {
    check(provider_id, Some(reason_code))?;
    if !table_exists(connection, TABLE)? {
        return Err(ProviderStoreError::Schema(TABLE.to_owned()));
    }
    in_write_savepoint(connection, || {
        let (mut ledger, _) = load_ledger(connection, provider_id, now_ms)?;
        if let Err(refusal) = ledger.accept(provider_id, reason_code, now_ms) {
            return Ok(Err(refusal));
        }
        connection.execute(
            "insert into quieted_provider_reasons (provider_id, reason_code, quieted, since_ms) \
             values (?1, ?2, 1, ?3) on conflict (provider_id, reason_code) \
             do update set quieted = 1, since_ms = excluded.since_ms",
            params![provider_id, reason_code, ms(now_ms)?],
        )?;
        Ok(Ok(()))
    })
}

/// Restores the configured level for the reason. Returns whether it was quieted. The count starts
/// again from `now_ms`, so the offer needs three fresh allows to come back.
pub fn undo_quiet(
    connection: &Connection,
    provider_id: &str,
    reason_code: &str,
    now_ms: u64,
) -> ProviderStoreResult<bool> {
    check(provider_id, Some(reason_code))?;
    if !table_exists(connection, TABLE)? {
        return Ok(false);
    }
    Ok(connection.execute(
        "update quieted_provider_reasons set quieted = 0, since_ms = ?3 \
         where provider_id = ?1 and reason_code = ?2 and quieted = 1",
        params![provider_id, reason_code, ms(now_ms)?],
    )? == 1)
}

/// Drops the quieted reasons of `provider_id` (disconnect), or all of them when `None` (purge).
pub fn forget_quieted_reasons(
    connection: &Connection,
    provider_id: Option<&str>,
) -> ProviderStoreResult<usize> {
    if !table_exists(connection, TABLE)? {
        return Ok(0);
    }
    Ok(match provider_id {
        Some(provider_id) => connection.execute(
            "delete from quieted_provider_reasons where provider_id = ?1",
            [provider_id],
        )?,
        None => connection.execute("delete from quieted_provider_reasons", [])?,
    })
}

#[cfg(test)]
#[path = "provider_integration_quiet_tests.rs"]
mod tests;
