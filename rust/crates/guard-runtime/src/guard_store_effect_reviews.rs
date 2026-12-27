//! Effect reviews and the answers saved for them (GSB-T111 to T114).
//!
//! A broker session asks this store whether a saved answer covers a held
//! effect. Answers bind the effect the broker observed, never the command
//! text that led to it: Always allow binds the effect class and key, Allow
//! once binds the effect digest and is spent by the one effect it names.
//!
//! Every answer is signed with the install's policy-integrity key. A row
//! whose signature does not verify covers nothing, and a store that cannot
//! be read covers nothing, so any failure holds the effect (S7).
//!
//! A review for a held class is marked `migrated` the first time it is
//! asked while a command approval saved before effect binding would have
//! let the same work through. Answering it saves the answer under the
//! effect key and ends the migration for that class (T114).

use guard_contracts::{
    EffectBindingV1, EffectChoiceV1, EffectClassId, EffectDecisionV1, EffectPreviewV1,
    EffectReviewKindV1, EffectReviewV1, EffectTier, Sha256Hex,
};
use guard_egress_broker::{HeldEffect, Release};
use guard_policy_snapshot::local_authority_integrity::{
    sign_local_authority_payload, verify_local_authority_payload,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

use crate::guard_store_db::{StoreError, StoreResult};
use crate::policy_integrity_resolver::PolicyIntegrityMaterial;

/// The signing purpose of a saved effect answer.
pub(crate) const PURPOSE: &str = "guard-effect-decision-v1";
/// The most pending reviews one listing returns.
const MAX_LISTED: i64 = 100;
/// The most saved command approvals the migration check reads.
const MAX_LEGACY: i64 = 2000;

const SCHEMA: &str = "
create table if not exists guard_effect_reviews (
    review_id text primary key,
    effect_digest text not null unique,
    kind text not null,
    effect_class text not null,
    tier text not null,
    effect_key text not null,
    preview text not null,
    migrated integer not null default 0,
    state text not null default 'pending',
    created_at text not null,
    answered_at text
);
create table if not exists guard_effect_decisions (
    decision_id text primary key,
    choice text not null,
    effect_class text not null,
    effect_key text not null,
    effect_digest text,
    created_at text not null,
    integrity_version integer not null,
    payload_hash text not null,
    payload_mac text not null,
    integrity_key_id text not null,
    signed_at text not null
);
create index if not exists idx_guard_effect_decisions_key
    on guard_effect_decisions (effect_class, effect_key);
create table if not exists guard_effect_migrations (
    effect_class text primary key,
    answered_at text not null
);
";

pub(crate) fn ensure(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch(SCHEMA)
}

/// Whether `table` exists, so a listing never writes the schema.
fn exists(connection: &Connection, table: &str) -> StoreResult<bool> {
    Ok(connection.query_row(
        "select exists(select 1 from sqlite_master where type = 'table' and name = ?1)",
        [table],
        |row| row.get(0),
    )?)
}

fn text<T: serde::Serialize>(value: &T) -> StoreResult<String> {
    match serde_json::to_value(value) {
        Ok(Value::String(text)) => Ok(text),
        _ => Err(StoreError::Invalid("effect_review_invalid")),
    }
}

fn parse<T: serde::de::DeserializeOwned>(text: String) -> StoreResult<T> {
    serde_json::from_value(Value::String(text))
        .map_err(|_| StoreError::Invalid("effect_review_invalid"))
}

/// The id of the review for one effect digest.
pub(crate) fn review_id(digest: &Sha256Hex) -> String {
    format!(
        "effect-{}",
        digest.as_str().get(..24).unwrap_or(digest.as_str())
    )
}

/// The signed fields of an answer, in the order they are signed.
fn signed(id: &str, decision: &EffectDecisionV1, created_at: &str) -> StoreResult<Value> {
    Ok(json!({
        "decision_id": id,
        "choice": text(&decision.choice)?,
        "effect_class": decision.class.as_str(),
        "effect_key": decision.key.as_str(),
        "effect_digest": decision.digest.as_ref().map(Sha256Hex::as_str),
        "created_at": created_at,
    }))
}

/// Save `decision`, signed. Its id is random, so two answers never collide.
pub(crate) fn save(
    connection: &Connection,
    material: &PolicyIntegrityMaterial,
    decision: &EffectDecisionV1,
    now: &str,
) -> StoreResult<String> {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|_| StoreError::Invalid("effect_decision_random"))?;
    let id = hex::encode(random);
    let payload = signed(&id, decision, now)?;
    let integrity =
        sign_local_authority_payload(&payload, &material.raw_key, &material.key_id, PURPOSE, now)
            .map_err(StoreError::Invalid)?;
    connection.execute(
        "insert into guard_effect_decisions (decision_id, choice, effect_class, effect_key, \
         effect_digest, created_at, integrity_version, payload_hash, payload_mac, \
         integrity_key_id, signed_at) values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            id,
            payload["choice"].as_str(),
            decision.class.as_str(),
            decision.key.as_str(),
            decision.digest.as_ref().map(Sha256Hex::as_str),
            now,
            integrity.integrity_version,
            integrity.payload_hash,
            integrity.payload_mac,
            integrity.integrity_key_id,
            integrity.signed_at,
        ],
    )?;
    Ok(id)
}

/// The verified answers saved for `class` and `key`, Always allow first.
fn answers(
    connection: &Connection,
    material: &PolicyIntegrityMaterial,
    class: &EffectClassId,
    key: &Sha256Hex,
) -> StoreResult<Vec<(String, EffectDecisionV1)>> {
    let mut statement = connection.prepare(
        "select decision_id, choice, effect_digest, created_at, integrity_version, \
         payload_hash, payload_mac, integrity_key_id, signed_at from guard_effect_decisions \
         where effect_class = ?1 and effect_key = ?2 \
         order by choice = 'always-allow' desc, created_at, decision_id",
    )?;
    let rows = statement.query_map(params![class.as_str(), key.as_str()], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, String>(3)?,
            json!({
                "integrity_version": row.get::<_, i64>(4)?,
                "payload_hash": row.get::<_, String>(5)?,
                "payload_mac": row.get::<_, String>(6)?,
                "integrity_key_id": row.get::<_, String>(7)?,
                "signed_at": row.get::<_, String>(8)?,
            }),
        ))
    })?;
    let mut verified = Vec::new();
    for row in rows {
        let (id, choice, digest, created_at, integrity) = row?;
        let Ok(choice) = parse::<EffectChoiceV1>(choice) else {
            continue;
        };
        let digest = match digest.map(Sha256Hex::try_from) {
            Some(Ok(digest)) => Some(digest),
            Some(Err(_)) => continue,
            None => None,
        };
        let decision = EffectDecisionV1 {
            choice,
            class: class.clone(),
            key: key.clone(),
            digest,
        };
        let payload = signed(&id, &decision, &created_at)?;
        let check = verify_local_authority_payload(
            &payload,
            &integrity,
            Some(&material.raw_key),
            Some(&material.key_id),
            PURPOSE,
        );
        if check.status == "valid" {
            verified.push((id, decision));
        }
    }
    Ok(verified)
}

/// An Allow once answer spent by [`release`], kept to restore if unsent.
pub(crate) type Spent = Vec<rusqlite::types::Value>;

/// Whether a saved answer covers `effect`. An Allow once answer is spent
/// here, in the same transaction that found it, and returned as it was.
pub(crate) fn release(
    connection: &Connection,
    material: &PolicyIntegrityMaterial,
    effect: &EffectBindingV1,
) -> StoreResult<(Release, Option<Spent>)> {
    ensure(connection)?;
    let transaction =
        rusqlite::Transaction::new_unchecked(connection, rusqlite::TransactionBehavior::Immediate)?;
    for (id, decision) in answers(&transaction, material, &effect.class, &effect.key)? {
        if !decision.covers(effect) {
            continue;
        }
        if decision.choice == EffectChoiceV1::AlwaysAllow {
            transaction.commit()?;
            return Ok((Release::Always, None));
        }
        let spent = transaction
            .query_row(
                "delete from guard_effect_decisions where decision_id = ?1 returning *",
                [&id],
                |row| {
                    (0..row.as_ref().column_count())
                        .map(|i| row.get(i))
                        .collect()
                },
            )
            .optional()?;
        if spent.is_some() {
            transaction.commit()?;
            return Ok((Release::Once, spent));
        }
    }
    Ok((Release::Ask, None))
}

/// Record a review for `effect`. A digest already pending keeps its review;
/// one answered before is asked again, unless a saved answer now covers it:
/// an `Ask` read before that answer is stale. `true` when the review is
/// newly pending, so the person is told once per hold.
pub(crate) fn record(
    connection: &Connection,
    material: Option<&PolicyIntegrityMaterial>,
    effect: &HeldEffect,
    now: &str,
) -> StoreResult<bool> {
    // A tier that asks nobody has no review to show.
    if effect.tier.asks_nobody() {
        return Err(StoreError::Invalid("effect_review_tier"));
    }
    ensure(connection)?;
    // One transaction, so an answer saved meanwhile is never missed.
    let transaction =
        rusqlite::Transaction::new_unchecked(connection, rusqlite::TransactionBehavior::Immediate)?;
    let binding = &effect.binding;
    if let Some(material) = material {
        let saved = answers(&transaction, material, &binding.class, &binding.key)?;
        if saved.iter().any(|(_, decision)| decision.covers(binding)) {
            return Ok(false);
        }
    }
    let connection = &*transaction;
    let class = &effect.binding.class;
    let migrated = effect.tier >= EffectTier::HeldCrossing
        && !migration_done(connection, class)?
        && command_approval_reaches(connection, class, now);
    let preview = serde_json::to_string(&effect.preview)
        .map_err(|_| StoreError::Invalid("effect_review_invalid"))?;
    let changed = connection.execute(
        "insert into guard_effect_reviews (review_id, effect_digest, kind, effect_class, tier, \
         effect_key, preview, migrated, state, created_at) \
         values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', ?9) \
         on conflict(effect_digest) do update set state = 'pending', answered_at = null, \
         kind = excluded.kind, migrated = excluded.migrated, created_at = excluded.created_at \
         where guard_effect_reviews.state != 'pending'",
        params![
            review_id(&effect.binding.digest),
            effect.binding.digest.as_str(),
            text(&effect.kind)?,
            class.as_str(),
            text(&effect.tier)?,
            effect.binding.key.as_str(),
            preview,
            migrated,
            now,
        ],
    )?;
    transaction.commit()?;
    Ok(changed > 0)
}

fn migration_done(connection: &Connection, class: &EffectClassId) -> StoreResult<bool> {
    Ok(connection.query_row(
        "select exists(select 1 from guard_effect_migrations where effect_class = ?1)",
        [class.as_str()],
        |row| row.get(0),
    )?)
}

/// Whether an unexpired saved command approval names a command that reaches
/// `class`. A store without those tables has none.
fn command_approval_reaches(connection: &Connection, class: &EffectClassId, now: &str) -> bool {
    let Some(reaches) = crate::guard_store_effect_command_reach::matcher(class.as_str()) else {
        return false;
    };
    let Ok(mut statement) = connection.prepare(
        "select r.raw_command_text from policy_decisions d join approval_requests r \
         on r.artifact_id = d.artifact_id and r.harness = d.harness \
         where d.scope = 'artifact' and d.action = 'allow' \
         and (d.expires_at is null or julianday(d.expires_at) > julianday(?1)) \
         and r.raw_command_text is not null order by d.decision_id desc limit ?2",
    ) else {
        return false;
    };
    let Ok(rows) = statement.query_map(params![now, MAX_LEGACY], |row| row.get::<_, String>(0))
    else {
        return false;
    };
    let found = rows.flatten().any(|command| reaches(&command));
    drop(statement);
    found
}

/// One stored review, as the approval center shows it.
fn review(row: &rusqlite::Row<'_>) -> rusqlite::Result<[String; 7]> {
    Ok([
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
    ])
}

fn build(fields: [String; 7], migrated: bool) -> StoreResult<EffectReviewV1> {
    let [id, digest, kind, class, tier, key, preview] = fields;
    let binding = EffectBindingV1 {
        class: EffectClassId::try_from(class)
            .map_err(|_| StoreError::Invalid("effect_review_invalid"))?,
        key: Sha256Hex::try_from(key).map_err(|_| StoreError::Invalid("effect_review_invalid"))?,
        digest: Sha256Hex::try_from(digest)
            .map_err(|_| StoreError::Invalid("effect_review_invalid"))?,
    };
    let preview: EffectPreviewV1 =
        serde_json::from_str(&preview).map_err(|_| StoreError::Invalid("effect_review_invalid"))?;
    let review = EffectReviewV1::new(
        id,
        parse::<EffectReviewKindV1>(kind)?,
        &binding,
        parse::<EffectTier>(tier)?,
        preview,
        migrated,
    );
    review.check().map_err(StoreError::Invalid)?;
    Ok(review)
}

const COLUMNS: &str =
    "review_id, effect_digest, kind, effect_class, tier, effect_key, preview, migrated";

/// The newest pending reviews, oldest first: holds nobody answered never hide a current one.
pub(crate) fn pending(connection: &Connection) -> StoreResult<Vec<EffectReviewV1>> {
    if !exists(connection, "guard_effect_reviews")? {
        return Ok(Vec::new());
    }
    let mut statement = connection.prepare(&format!(
        "select {COLUMNS} from (select {COLUMNS}, created_at from guard_effect_reviews where \
         state = 'pending' order by created_at desc, review_id desc limit ?1) order by created_at, review_id"
    ))?;
    let rows = statement.query_map([MAX_LISTED], |row| {
        Ok((review(row)?, row.get::<_, bool>(7)?))
    })?;
    let mut reviews = Vec::new();
    for row in rows {
        let (fields, migrated) = row?;
        // A row that no longer reads as a valid review is not offered.
        if let Ok(review) = build(fields, migrated) {
            reviews.push(review);
        }
    }
    Ok(reviews)
}

/// The review pending under `id`, if any.
pub(crate) fn open(connection: &Connection, id: &str) -> StoreResult<Option<EffectReviewV1>> {
    ensure(connection)?;
    let found = connection
        .query_row(
            &format!(
                "select {COLUMNS} from guard_effect_reviews \
                 where review_id = ?1 and state = 'pending'"
            ),
            [id],
            |row| Ok((review(row)?, row.get::<_, bool>(7)?)),
        )
        .optional()?;
    found
        .map(|(fields, migrated)| build(fields, migrated))
        .transpose()
}

/// Answer the pending review `id` with `choice`: save the answer under the
/// effect key, close the review, and end a migration it carried. The
/// answered review, or `None` when nothing is pending under that id.
pub(crate) fn answer(
    connection: &Connection,
    material: &PolicyIntegrityMaterial,
    id: &str,
    choice: EffectChoiceV1,
    now: &str,
) -> StoreResult<Option<EffectReviewV1>> {
    let Some(review) = open(connection, id)? else {
        return Ok(None);
    };
    let decision = EffectDecisionV1 {
        choice,
        class: review.effect_class.clone(),
        key: review.effect_key.clone(),
        digest: (choice == EffectChoiceV1::AllowOnce).then(|| review.effect_digest.clone()),
    };
    save(connection, material, &decision, now)?;
    connection.execute(
        "update guard_effect_reviews set state = 'answered', answered_at = ?2 \
         where review_id = ?1",
        params![id, now],
    )?;
    // Always allow closes every review under its key; Allow once, one digest.
    if choice == EffectChoiceV1::AlwaysAllow {
        connection.execute(
            "update guard_effect_reviews set state = 'answered', answered_at = ?1 \
             where state = 'pending' and effect_class = ?2 and effect_key = ?3",
            params![
                now,
                review.effect_class.as_str(),
                review.effect_key.as_str()
            ],
        )?;
    }
    if review.migrated {
        connection.execute(
            "insert or ignore into guard_effect_migrations (effect_class, answered_at) \
             values (?1, ?2)",
            params![review.effect_class.as_str(), now],
        )?;
    }
    Ok(Some(review))
}

/// The saved answers, newest first, without their signatures.
pub(crate) fn decisions(connection: &Connection) -> StoreResult<Vec<Value>> {
    if !exists(connection, "guard_effect_decisions")? {
        return Ok(Vec::new());
    }
    let mut statement = connection.prepare(
        "select decision_id, choice, effect_class, effect_key, effect_digest, created_at \
         from guard_effect_decisions order by created_at desc, decision_id limit 500",
    )?;
    let rows = statement.query_map([], |row| {
        Ok(json!({
            "decisionId": row.get::<_, String>(0)?,
            "choice": row.get::<_, String>(1)?,
            "effectClass": row.get::<_, String>(2)?,
            "effectKey": row.get::<_, String>(3)?,
            "effectDigest": row.get::<_, Option<String>>(4)?,
            "createdAt": row.get::<_, String>(5)?,
        }))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Remove a saved answer. Whether one was removed.
pub(crate) fn remove(connection: &Connection, id: &str) -> StoreResult<bool> {
    ensure(connection)?;
    Ok(connection.execute(
        "delete from guard_effect_decisions where decision_id = ?1",
        [id],
    )? == 1)
}

#[cfg(test)]
#[path = "guard_store_effect_reviews_tests.rs"]
mod tests;
