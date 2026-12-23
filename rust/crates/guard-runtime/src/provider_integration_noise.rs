//! The provider noise record (BP-T182, PRD 6.6): what each connected provider did to decisions over
//! the last seven days, for the noise view on the provider page and in
//! `hol-guard integrations status <id>`.
//!
//! The decision path writes one row per provider, capability, subject and signal revision when a
//! provider answer changed or would have changed a decision. A second call on the same subject
//! with the same answer adds nothing, which is the "one review per subject per signal version"
//! count of BP-T176.
//!
//! What a row may hold, as in the provider tables: a provider id, a capability, a subject digest,
//! the signal revision, the effect, the answer's reason codes and times. Never a URL, path or page
//! text. Rows older than [`NOISE_WINDOW_MS`] are dropped on the next write, at most
//! [`MAX_EFFECTS_PER_PROVIDER`] are kept per provider, and disconnect and the provider purge drop
//! them all.
//!
//! The table is named outside the `provider_` prefix the provider schema check owns, like the
//! lookup queue, so adding it does not change that check.

use std::collections::BTreeMap;

use guard_contracts::{
    provider_id_is_valid, provider_reason_code_is_valid, sha256_hex_is_valid, ProviderCapabilityV1,
    ProviderEffectLevelV1,
};
use rusqlite::{params, Connection, OptionalExtension};

use crate::provider_integration_quiet::{ensure_provider_quiet_schema, forget_quieted_reasons};
use crate::provider_integration_store::{
    capability_settings, in_write_savepoint, ProviderStoreError, ProviderStoreResult,
};

/// The span the noise view counts: seven days.
pub const NOISE_WINDOW_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Rows kept per provider; the oldest go first past this.
pub const MAX_EFFECTS_PER_PROVIDER: i64 = 2_048;

const SCHEMA: &str = "create table if not exists recent_provider_effects (
    provider_id text not null,
    capability text not null,
    subject_digest text not null,
    revision integer not null check (revision >= 1),
    effect text not null,
    reason_codes text not null,
    at_ms integer not null,
    allowed_at_ms integer,
    primary key (provider_id, capability, subject_digest, revision)
)";

/// Creates the noise table, and the quieted reasons built on its allow-throughs, when absent.
pub fn ensure_provider_noise_schema(connection: &Connection) -> ProviderStoreResult<()> {
    connection.execute_batch(SCHEMA)?;
    ensure_provider_quiet_schema(connection)
}

/// What one provider answer did to a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RecordedEffect {
    /// The answer raised a review Guard would not have raised.
    Review,
    /// The answer blocked the action (`danger` under `enforce`).
    Block,
    /// `observe`: the answer would have raised a review.
    WouldHaveReviewed,
    /// A non-`ok` answer that only showed as a finding: unverified `caution`, or one the session's
    /// caps quieted.
    Quieted,
}

impl RecordedEffect {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Review => "review",
            Self::Block => "block",
            Self::WouldHaveReviewed => "would_have_reviewed",
            Self::Quieted => "quieted",
        }
    }

    fn parse(text: &str) -> ProviderStoreResult<Self> {
        Ok(match text {
            "review" => Self::Review,
            "block" => Self::Block,
            "would_have_reviewed" => Self::WouldHaveReviewed,
            "quieted" => Self::Quieted,
            _ => return Err(ProviderStoreError::Schema("row:effect".to_owned())),
        })
    }
}

/// One provider effect to record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectRecord {
    pub provider_id: String,
    pub capability: ProviderCapabilityV1,
    pub subject_digest: String,
    pub revision: u64,
    pub effect: RecordedEffect,
    pub reason_codes: Vec<String>,
}

fn ms(value: u64) -> ProviderStoreResult<i64> {
    i64::try_from(value).map_err(|_| ProviderStoreError::Invalid("time"))
}

fn check(record: &EffectRecord) -> ProviderStoreResult<()> {
    if !provider_id_is_valid(&record.provider_id) {
        return Err(ProviderStoreError::Invalid("provider_id"));
    }
    if !sha256_hex_is_valid(&record.subject_digest) {
        return Err(ProviderStoreError::Invalid("subject_digest"));
    }
    if record.revision == 0 {
        return Err(ProviderStoreError::Invalid("revision"));
    }
    if !record
        .reason_codes
        .iter()
        .all(|code| provider_reason_code_is_valid(code))
    {
        return Err(ProviderStoreError::Invalid("reason_codes"));
    }
    Ok(())
}

fn table_exists(connection: &Connection) -> ProviderStoreResult<bool> {
    Ok(connection
        .query_row(
            "select 1 from sqlite_master where type = 'table' and name = 'recent_provider_effects'",
            [],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// Records one effect. Returns whether a new row was written: the same provider, capability,
/// subject and revision is counted once. A store without the noise table records nothing.
pub fn record_provider_effect(
    connection: &Connection,
    record: &EffectRecord,
    now_ms: u64,
) -> ProviderStoreResult<bool> {
    check(record)?;
    if !table_exists(connection)? {
        return Ok(false);
    }
    let revision =
        i64::try_from(record.revision).map_err(|_| ProviderStoreError::Invalid("revision"))?;
    let now = ms(now_ms)?;
    let cutoff = ms(now_ms.saturating_sub(NOISE_WINDOW_MS))?;
    let mut codes: Vec<&str> = record.reason_codes.iter().map(String::as_str).collect();
    codes.sort_unstable();
    codes.dedup();
    in_write_savepoint(connection, || {
        connection.execute(
            "delete from recent_provider_effects where at_ms < ?1",
            [cutoff],
        )?;
        let added = connection.execute(
            "insert or ignore into recent_provider_effects (provider_id, capability, \
                 subject_digest, revision, effect, reason_codes, at_ms) \
             values (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                record.provider_id,
                record.capability.as_str(),
                record.subject_digest,
                revision,
                record.effect.as_str(),
                codes.join(","),
                now
            ],
        )?;
        connection.execute(
            "delete from recent_provider_effects where provider_id = ?1 and rowid not in \
             (select rowid from recent_provider_effects where provider_id = ?1 \
              order by at_ms desc, rowid desc limit ?2)",
            params![record.provider_id, MAX_EFFECTS_PER_PROVIDER],
        )?;
        Ok(added == 1)
    })
}

/// Marks the latest provider-caused review of a subject as allowed through by the user. Returns
/// whether a row changed: an allow of an action no provider reviewed changes nothing. An older
/// review is never marked in its place: once the latest is allowed, a second allow of the same
/// answer counts nothing more.
pub fn mark_allowed_through(
    connection: &Connection,
    provider_id: &str,
    capability: ProviderCapabilityV1,
    subject_digest: &str,
    now_ms: u64,
) -> ProviderStoreResult<bool> {
    if !provider_id_is_valid(provider_id) {
        return Err(ProviderStoreError::Invalid("provider_id"));
    }
    if !sha256_hex_is_valid(subject_digest) {
        return Err(ProviderStoreError::Invalid("subject_digest"));
    }
    if !table_exists(connection)? {
        return Ok(false);
    }
    let now = ms(now_ms)?;
    Ok(connection.execute(
        "update recent_provider_effects set allowed_at_ms = ?4 where allowed_at_ms is null \
         and rowid = (select rowid from recent_provider_effects where provider_id = ?1 \
          and capability = ?2 and subject_digest = ?3 and effect = 'review' \
          order by revision desc limit 1)",
        params![provider_id, capability.as_str(), subject_digest, now],
    )? == 1)
}

/// The provider-caused reviews of `subject_digest` the user allowed through within
/// [`NOISE_WINDOW_MS`] of `now_ms`, as (provider, signal revision). An older row covers nothing,
/// so the next call asks once and records a fresh review the user can allow through again. A
/// store without the noise table has none.
pub fn allowed_through_reviews(
    connection: &Connection,
    capability: ProviderCapabilityV1,
    subject_digest: &str,
    now_ms: u64,
) -> ProviderStoreResult<Vec<(String, u64)>> {
    if !table_exists(connection)? {
        return Ok(Vec::new());
    }
    let cutoff = ms(now_ms.saturating_sub(NOISE_WINDOW_MS))?;
    let mut statement = connection.prepare(
        "select provider_id, revision from recent_provider_effects where capability = ?1 \
         and subject_digest = ?2 and effect = 'review' and allowed_at_ms is not null \
         and at_ms >= ?3",
    )?;
    let mut rows = statement.query(params![capability.as_str(), subject_digest, cutoff])?;
    let mut allowed = Vec::new();
    while let Some(row) = rows.next()? {
        let provider_id: String = row.get(0)?;
        let revision: i64 = row.get(1)?;
        let Ok(revision) = u64::try_from(revision) else {
            return Err(ProviderStoreError::Invalid("revision"));
        };
        allowed.push((provider_id, revision));
    }
    Ok(allowed)
}

/// The noise view for one provider over the last seven days.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProviderNoiseSummary {
    /// Reviews the provider caused.
    pub reviews: u64,
    /// Of those, how many the user allowed through.
    pub allowed_through: u64,
    pub blocks: u64,
    /// Reviews `observe` held back.
    pub would_have_reviewed: u64,
    /// How often each reason code was quieted to a finding.
    pub quieted_reason_codes: BTreeMap<String, u64>,
    /// The stored effect level of every capability.
    pub effect_levels: BTreeMap<ProviderCapabilityV1, ProviderEffectLevelV1>,
}

/// Counts the provider's effects in the seven days before `now_ms`.
pub fn provider_noise_summary(
    connection: &Connection,
    provider_id: &str,
    now_ms: u64,
) -> ProviderStoreResult<ProviderNoiseSummary> {
    if !provider_id_is_valid(provider_id) {
        return Err(ProviderStoreError::Invalid("provider_id"));
    }
    let mut summary = ProviderNoiseSummary {
        effect_levels: capability_settings(connection, provider_id)?
            .into_iter()
            .map(|(capability, setting)| (capability, setting.effect_level))
            .collect(),
        ..ProviderNoiseSummary::default()
    };
    if !table_exists(connection)? {
        return Ok(summary);
    }
    let cutoff = ms(now_ms.saturating_sub(NOISE_WINDOW_MS))?;
    let mut statement = connection.prepare(
        "select effect, reason_codes, allowed_at_ms from recent_provider_effects \
         where provider_id = ?1 and at_ms >= ?2 and at_ms <= ?3",
    )?;
    let mut rows = statement.query(params![provider_id, cutoff, ms(now_ms)?])?;
    while let Some(row) = rows.next()? {
        let effect = RecordedEffect::parse(&row.get::<_, String>(0)?)?;
        let codes: String = row.get(1)?;
        let allowed: Option<i64> = row.get(2)?;
        match effect {
            RecordedEffect::Review => {
                summary.reviews += 1;
                summary.allowed_through += u64::from(allowed.is_some());
            }
            RecordedEffect::Block => summary.blocks += 1,
            RecordedEffect::WouldHaveReviewed => summary.would_have_reviewed += 1,
            RecordedEffect::Quieted => {
                for code in codes.split(',').filter(|code| !code.is_empty()) {
                    if !provider_reason_code_is_valid(code) {
                        return Err(ProviderStoreError::Schema("row:reason_codes".to_owned()));
                    }
                    *summary
                        .quieted_reason_codes
                        .entry(code.to_owned())
                        .or_default() += 1;
                }
            }
        }
    }
    Ok(summary)
}

/// Drops every effect and quieted reason of `provider_id` (disconnect), or all of them when `None`
/// (purge). Returns the effects dropped. A store without the noise table has no effect to drop.
pub fn forget_provider_effects(
    connection: &Connection,
    provider_id: Option<&str>,
) -> ProviderStoreResult<usize> {
    forget_quieted_reasons(connection, provider_id)?;
    if !table_exists(connection)? {
        return Ok(0);
    }
    Ok(match provider_id {
        Some(provider_id) => connection.execute(
            "delete from recent_provider_effects where provider_id = ?1",
            [provider_id],
        )?,
        None => connection.execute("delete from recent_provider_effects", [])?,
    })
}

#[cfg(test)]
#[path = "provider_integration_noise_tests.rs"]
mod tests;
