//! The shadow stage of a provider capability (BPN-T100): how often a provider's answers agree with
//! Guard's own decision while the capability only records findings.
//!
//! A new connection starts every capability at `observe`, and the ones Guard can compare start a
//! trial. While a capability stays at `observe`, the decision path writes one row per provider,
//! capability and subject: whether the provider's fresh answer warned, and whether Guard stopped the
//! action without it. A later answer about the same subject replaces the row; the same answer adds
//! nothing. During the trial a person can let the capability ask only once
//! [`COMPARED_ANSWERS_NEEDED`] subjects are compared, so the counts are there to read first. The
//! trial ends with that change, so a capability turned down later goes back up at once. Managed
//! policy sets a level directly.
//!
//! What a row holds: a provider id, a capability, a subject digest, the signal revision, two flags
//! and a time. Never a URL, path or page text. At most [`MAX_COMPARED_PER_PROVIDER`] rows are kept
//! per provider, and disconnect and the provider purge drop them all.

use guard_contracts::{
    provider_id_is_valid, sha256_hex_is_valid, ProviderCapabilityV1, ProviderComparisonV1,
    ProviderEffectLevelV1, ProviderVerdictV1,
};
use rusqlite::{params, Connection, OptionalExtension};

use crate::provider_integration_decide::ProviderDecision;
use crate::provider_integration_quiet::table_exists;
use crate::provider_integration_store::{
    in_write_savepoint, put_capability_setting, CapabilitySetting, ProviderStoreError,
    ProviderStoreResult,
};

/// How many subjects a capability compares before a person can let it ask or block.
pub const COMPARED_ANSWERS_NEEDED: u64 = 20;
/// Rows kept per provider; the oldest go first past this.
pub const MAX_COMPARED_PER_PROVIDER: i64 = 2_048;

/// The capabilities the decision path asks about, so the only ones that gather comparisons. A trial
/// of any other would never end.
const COMPARED_CAPABILITIES: [ProviderCapabilityV1; 2] = [
    ProviderCapabilityV1::OriginReputation,
    ProviderCapabilityV1::ScriptIntegrity,
];

const TABLE: &str = "compared_provider_answers";
const TRIALS: &str = "compared_provider_trials";
const SCHEMA: &str = "create table if not exists compared_provider_trials (
    provider_id text not null,
    capability text not null,
    primary key (provider_id, capability)
);
create table if not exists compared_provider_answers (
    provider_id text not null,
    capability text not null,
    subject_digest text not null,
    revision integer not null check (revision >= 1),
    warned integer not null check (warned in (0, 1)),
    guard_stopped integer not null check (guard_stopped in (0, 1)),
    at_ms integer not null,
    primary key (provider_id, capability, subject_digest)
)";

/// Creates the comparison table when absent.
pub fn ensure_provider_compared_schema(connection: &Connection) -> ProviderStoreResult<()> {
    Ok(connection.execute_batch(SCHEMA)?)
}

/// One provider answer set beside Guard's own decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparedAnswer {
    pub provider_id: String,
    pub capability: ProviderCapabilityV1,
    pub subject_digest: String,
    pub revision: u64,
    /// The provider answered `caution` or `danger`.
    pub warned: bool,
    /// Guard reviewed or blocked the action before any provider answer counted.
    pub guard_stopped: bool,
}

/// The comparisons a decision holds: one per fresh answer of a capability that only records.
/// `unknown` is no opinion, so it is not compared.
pub(crate) fn compared_answers(
    decided: &ProviderDecision,
    capability: ProviderCapabilityV1,
    subject_digest: &str,
    guard_stopped: bool,
) -> Vec<ComparedAnswer> {
    decided
        .answers
        .iter()
        .filter(|answer| {
            answer.fresh && answer.observed_only && answer.verdict != ProviderVerdictV1::Unknown
        })
        .map(|answer| ComparedAnswer {
            provider_id: answer.provider_id.clone(),
            capability,
            subject_digest: subject_digest.to_owned(),
            revision: answer.revision,
            warned: matches!(
                answer.verdict,
                ProviderVerdictV1::Caution | ProviderVerdictV1::Danger
            ),
            guard_stopped,
        })
        .collect()
}

/// Records one comparison. Returns whether a row was written. An answer already compared is found
/// by a read, so a repeated call takes no write lock. A provider disconnected since it answered
/// gets none: its rows went with the connection.
pub fn record_compared_answer(
    connection: &Connection,
    answer: &ComparedAnswer,
    now_ms: u64,
) -> ProviderStoreResult<bool> {
    if !provider_id_is_valid(&answer.provider_id) {
        return Err(ProviderStoreError::Invalid("provider_id"));
    }
    if !sha256_hex_is_valid(&answer.subject_digest) {
        return Err(ProviderStoreError::Invalid("subject_digest"));
    }
    let revision = i64::try_from(answer.revision)
        .ok()
        .filter(|revision| *revision >= 1)
        .ok_or(ProviderStoreError::Invalid("revision"))?;
    let now = i64::try_from(now_ms).map_err(|_| ProviderStoreError::Invalid("time"))?;
    if !table_exists(connection, TABLE)? {
        return Ok(false);
    }
    let known: Option<i64> = connection
        .query_row(
            "select revision from compared_provider_answers \
             where provider_id = ?1 and capability = ?2 and subject_digest = ?3",
            params![
                answer.provider_id,
                answer.capability.as_str(),
                answer.subject_digest
            ],
            |row| row.get(0),
        )
        .optional()?;
    if known.is_some_and(|known| known >= revision) {
        return Ok(false);
    }
    in_write_savepoint(connection, || {
        let written = connection.execute(
            "insert into compared_provider_answers (provider_id, capability, subject_digest, \
                 revision, warned, guard_stopped, at_ms) select ?1, ?2, ?3, ?4, ?5, ?6, ?7 \
             where exists (select 1 from provider_connections where provider_id = ?1) \
             on conflict (provider_id, capability, subject_digest) do update set \
                 revision = excluded.revision, warned = excluded.warned, \
                 guard_stopped = excluded.guard_stopped, at_ms = excluded.at_ms \
             where excluded.revision > compared_provider_answers.revision",
            params![
                answer.provider_id,
                answer.capability.as_str(),
                answer.subject_digest,
                revision,
                answer.warned,
                answer.guard_stopped,
                now
            ],
        )?;
        connection.execute(
            "delete from compared_provider_answers where provider_id = ?1 and rowid not in \
             (select rowid from compared_provider_answers where provider_id = ?1 \
              order by at_ms desc, rowid desc limit ?2)",
            params![answer.provider_id, MAX_COMPARED_PER_PROVIDER],
        )?;
        Ok(written == 1)
    })
}

/// How the provider's answers for `capability` compare with Guard's own decisions so far.
pub fn provider_comparison(
    connection: &Connection,
    provider_id: &str,
    capability: ProviderCapabilityV1,
) -> ProviderStoreResult<ProviderComparisonV1> {
    let mut comparison = ProviderComparisonV1 {
        capability,
        compared: 0,
        agreed: 0,
        provider_only: 0,
        guard_only: 0,
        needed: COMPARED_ANSWERS_NEEDED,
    };
    if !table_exists(connection, TABLE)? {
        return Ok(comparison);
    }
    let mut statement = connection.prepare(
        "select warned, guard_stopped, count(*) from compared_provider_answers \
         where provider_id = ?1 and capability = ?2 group by warned, guard_stopped",
    )?;
    let mut rows = statement.query(params![provider_id, capability.as_str()])?;
    while let Some(row) = rows.next()? {
        let (warned, stopped): (bool, bool) = (row.get(0)?, row.get(1)?);
        let count = u64::try_from(row.get::<_, i64>(2)?).unwrap_or_default();
        comparison.compared += count;
        match (warned, stopped) {
            (true, false) => comparison.provider_only += count,
            (false, true) => comparison.guard_only += count,
            _ => comparison.agreed += count,
        }
    }
    Ok(comparison)
}

/// Puts a new connection in the shadow stage: findings are recorded and no decision changes. Every
/// capability gets a row, also one the manifest does not declare yet, so a later manifest cannot
/// add one that starts out asking. The ones Guard compares start their trial.
pub(crate) fn start_shadow_stage(
    connection: &Connection,
    provider_id: &str,
) -> ProviderStoreResult<()> {
    ProviderCapabilityV1::ALL
        .into_iter()
        .try_for_each(|capability| {
            put_capability_setting(
                connection,
                provider_id,
                capability,
                CapabilitySetting {
                    effect_level: ProviderEffectLevelV1::Observe,
                    require_fresh: false,
                },
            )
        })?;
    if !table_exists(connection, TRIALS)? {
        ensure_provider_compared_schema(connection)?;
    }
    COMPARED_CAPABILITIES
        .into_iter()
        .try_for_each(|capability| {
            connection.execute(
                "insert or ignore into compared_provider_trials (provider_id, capability) values (?1, ?2)",
                params![provider_id, capability.as_str()],
            )?;
            Ok(())
        })
}

/// Whether `capability` is still in the trial a new connection starts.
pub(crate) fn in_trial(
    connection: &Connection,
    provider_id: &str,
    capability: ProviderCapabilityV1,
) -> ProviderStoreResult<bool> {
    if !table_exists(connection, TRIALS)? {
        return Ok(false);
    }
    Ok(connection
        .query_row(
            "select 1 from compared_provider_trials where provider_id = ?1 and capability = ?2",
            params![provider_id, capability.as_str()],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// Whether moving `capability` from `current` to `requested` would let it ask before its trial has
/// enough comparisons. A setting that asks no more than `current` never does, also when managed
/// policy already set the level it repeats.
pub(crate) fn still_comparing(
    connection: &Connection,
    provider_id: &str,
    capability: ProviderCapabilityV1,
    current: CapabilitySetting,
    requested: CapabilitySetting,
) -> ProviderStoreResult<bool> {
    let asks_more = requested.effect_level > current.effect_level
        || (requested.require_fresh && !current.require_fresh);
    Ok(asks_more
        && in_trial(connection, provider_id, capability)?
        && provider_comparison(connection, provider_id, capability)?.compared
            < COMPARED_ANSWERS_NEEDED)
}

/// Ends the trial of `capability`, once a person let it ask.
pub(crate) fn end_trial(
    connection: &Connection,
    provider_id: &str,
    capability: ProviderCapabilityV1,
) -> ProviderStoreResult<()> {
    if table_exists(connection, TRIALS)? {
        connection.execute(
            "delete from compared_provider_trials where provider_id = ?1 and capability = ?2",
            params![provider_id, capability.as_str()],
        )?;
    }
    Ok(())
}

/// Drops the comparisons and trials of `provider_id` (disconnect), or all of them when `None`
/// (purge). Returns how many comparisons went.
pub fn forget_compared_answers(
    connection: &Connection,
    provider_id: Option<&str>,
) -> ProviderStoreResult<usize> {
    if table_exists(connection, TRIALS)? {
        connection.execute(
            "delete from compared_provider_trials where ?1 is null or provider_id = ?1",
            [provider_id],
        )?;
    }
    if !table_exists(connection, TABLE)? {
        return Ok(0);
    }
    Ok(match provider_id {
        Some(provider_id) => connection.execute(
            "delete from compared_provider_answers where provider_id = ?1",
            [provider_id],
        )?,
        None => connection.execute("delete from compared_provider_answers", [])?,
    })
}

#[cfg(test)]
#[path = "provider_integration_compared_tests.rs"]
mod tests;
