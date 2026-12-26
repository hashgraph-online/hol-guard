//! The store-backed releaser a broker session checks held effects against,
//! and the store methods the approval center calls (GSB-T111 to T114).
//!
//! Answering a held review saves the answer and commits it. The caller then
//! replays the held effect with no store lock or storage gate held, and
//! spends an Allow once answer the replay used. An effect no live session
//! holds any more is released by the saved answer the next time it is
//! attempted.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use guard_command::local_supply_chain::Timestamp;
use guard_contracts::EffectTier;
use guard_egress_broker::{EffectRelease, HeldEffect, Release};
use rusqlite::Connection;
use serde_json::{json, Value};

use crate::encrypted_secret_store::EncryptedFileSecretStore;
use crate::guard_store_args::Args;
use crate::guard_store_db::{StoreError, StoreResult};
use crate::guard_store_effect_presence as presence;
use crate::guard_store_effect_reviews as reviews;
use crate::guard_store_mission_grants as grants;
use crate::guard_store_org_rules as organization;
use crate::hook_evidence_store_gate::{hold_storage_gate, StorageGateHold};
use crate::policy_integrity_resolver::{resolve_integrity_state, PolicyIntegrityMaterial};

pub(crate) const LIST_METHOD: &str = "list_effect_reviews";
pub(crate) const ANSWER_METHOD: &str = "answer_effect_review";
pub(crate) const DECISIONS_METHOD: &str = "list_effect_decisions";
pub(crate) const REMOVE_METHOD: &str = "remove_effect_decision";

const UNSIGNED: StoreError = StoreError::Invalid("effect_decision_unsigned");
const BUSY: Duration = Duration::from_secs(2);

/// The install's policy-integrity key, when it resolves.
pub(crate) fn material(guard_home: &Path) -> Option<PolicyIntegrityMaterial> {
    let resolved = std::fs::canonicalize(guard_home).unwrap_or_else(|_| guard_home.to_path_buf());
    let mut secrets = EncryptedFileSecretStore::new(&resolved);
    resolve_integrity_state(&mut secrets, &resolved).0
}

/// The releaser of one broker session: the store under a Guard home.
#[derive(Debug)]
pub(crate) struct StoreRelease {
    guard_home: PathBuf,
    unattended: bool,
    /// The anchored keys and the time an organization rule is checked at, in
    /// place of the machine's own keys and the clock.
    #[cfg(test)]
    pinned: Option<(Vec<guard_policy_bundle::keys::Key>, f64)>,
    /// The Allow once answers spent on releases not yet settled, by digest.
    spent: Mutex<HashMap<String, PendingSettlement>>,
}

#[derive(Debug)]
struct PendingSettlement {
    answer: reviews::Spent,
    store: Option<(Connection, StorageGateHold)>,
}

impl StoreRelease {
    pub(crate) fn new(guard_home: &Path) -> Self {
        Self {
            guard_home: guard_home.to_path_buf(),
            unattended: false,
            #[cfg(test)]
            pinned: None,
            spent: Mutex::default(),
        }
    }

    /// This releaser, on a host where nobody answers reviews (GSB-T125).
    pub(crate) fn with_unattended(mut self, unattended: bool) -> Self {
        self.unattended = unattended;
        self
    }

    /// This releaser checking organization rules against `keys` at `now`.
    #[cfg(test)]
    pub(crate) fn pinned(mut self, keys: Vec<guard_policy_bundle::keys::Key>, now: f64) -> Self {
        self.pinned = Some((keys, now));
        self
    }

    fn released_by_rule(&self, connection: &Connection, effect: &HeldEffect) -> bool {
        #[cfg(test)]
        if let Some((keys, now)) = &self.pinned {
            return self.rule_covers(connection, effect, keys, *now);
        }
        let Some(now) = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|elapsed| elapsed.as_secs_f64())
        else {
            return false;
        };
        self.rule_covers(connection, effect, &organization::anchored_keys(), now)
    }

    fn rule_covers(
        &self,
        connection: &Connection,
        effect: &HeldEffect,
        keys: &[guard_policy_bundle::keys::Key],
        now: f64,
    ) -> bool {
        organization::released_by_rule(
            connection,
            &self.guard_home,
            keys,
            &effect.binding,
            effect.tier,
            now,
        )
        .is_some()
    }

    fn connect(&self) -> Option<(StorageGateHold, Connection)> {
        // A home that is not there is not created: nothing is saved there.
        if !self.guard_home.is_dir() {
            return None;
        }
        let gate = hold_storage_gate(&self.guard_home, Duration::ZERO).ok()?;
        let connection = Connection::open(self.guard_home.join("guard.db")).ok()?;
        connection.busy_timeout(BUSY).ok()?;
        Some((gate, connection))
    }
}

impl EffectRelease for StoreRelease {
    fn release(&self, effect: &HeldEffect) -> Release {
        // The store first: a releaser never creates a missing home.
        let Some((gate, connection)) = self.connect() else {
            return Release::Ask;
        };
        let Some(material) = material(&self.guard_home) else {
            return Release::Ask;
        };
        let (saved, spent) = reviews::release(&connection, &material, &effect.binding)
            .unwrap_or((Release::Ask, None));
        if let Some(answer) = spent {
            let digest = effect.binding.digest.as_str().to_owned();
            self.spent.lock().unwrap_or_else(|e| e.into_inner()).insert(
                digest,
                PendingSettlement {
                    answer,
                    store: Some((connection, gate)),
                },
            );
            return saved;
        }
        if saved.releases() || effect.tier != EffectTier::HeldCrossing {
            return saved;
        }
        // A grant issued ahead of time releases a held crossing on its exact
        // class and target (GSB-T124). A denied effect never reaches here.
        if grants::consume(&connection, &self.guard_home, &effect.binding).is_some() {
            return Release::Grant;
        }
        // On an unattended host only, an organization rule an administrator
        // signed outside this host may name the class and target (GSR-T077).
        // An attended host never consults one: a person answers there.
        if self.unattended && self.released_by_rule(&connection, effect) {
            return Release::Rule;
        }
        Release::Ask
    }

    fn ask(&self, effect: &HeldEffect) {
        let Some((gate, connection)) = self.connect() else {
            return;
        };
        // The person hears of a new hold from the system, never from the
        // agent's text (GSB-T128).
        let material = material(&self.guard_home);
        let now = Timestamp::now_utc().isoformat();
        let recorded = reviews::record(&connection, material.as_ref(), effect, &now);
        drop(connection);
        drop(gate);
        if matches!(recorded, Ok(true)) {
            crate::effect_review_notice::held(&self.guard_home, effect);
        }
    }

    fn unattended(&self) -> bool {
        self.unattended
    }

    fn settled(&self, effect: &HeldEffect, sent: bool) {
        let digest = effect.binding.digest.as_str();
        let mut spent = self.spent.lock().unwrap_or_else(|e| e.into_inner());
        // A release that never reached the remote gives its Allow once back,
        // as it was signed: the identical retry is released by it again. The
        // copy is kept until the answer is back in the store, so a store that
        // could not be written loses nothing a later settle could restore.
        let restored = sent
            || spent.get_mut(digest).is_none_or(|entry| {
                // A failed restore keeps the signed answer available for
                // another settlement. It must give up the gate meanwhile.
                let store = entry
                    .store
                    .take()
                    .or_else(|| self.connect().map(|(gate, connection)| (connection, gate)));
                store
                    .as_ref()
                    .is_some_and(|(connection, _gate)| restore(connection, &entry.answer).is_ok())
            });
        if restored {
            spent.remove(digest);
        }
    }
}

/// Put back an Allow once answer `reviews::release` spent, as it was signed.
pub(crate) fn restore(connection: &Connection, spent: &reviews::Spent) -> StoreResult<()> {
    let marks = vec!["?"; spent.len()].join(", ");
    let sql = format!("insert or ignore into guard_effect_decisions values ({marks})");
    connection.execute(&sql, rusqlite::params_from_iter(spent))?;
    Ok(())
}

/// `list_effect_reviews`: the pending reviews.
pub(crate) fn list(connection: &Connection) -> StoreResult<Value> {
    let reviews = reviews::pending(connection)?;
    Ok(json!({ "reviews": reviews }))
}

/// `list_effect_decisions`: the saved answers.
pub(crate) fn decisions(connection: &Connection) -> StoreResult<Value> {
    Ok(json!({ "decisions": reviews::decisions(connection)? }))
}

/// `remove_effect_decision`: remove one saved answer.
pub(crate) fn remove(connection: &Connection, args: &Args) -> StoreResult<Value> {
    let id = args.str("decision_id")?;
    Ok(json!({ "removed": reviews::remove(connection, id)? }))
}

/// `answer_effect_review`: save the answer. A held review needs the proof of
/// presence `args` carries, checked and spent in the same transaction; a
/// refusal saves nothing. The edge replays a held effect after this.
pub(crate) fn answer(connection: &Connection, guard_home: &str, args: &Args) -> StoreResult<Value> {
    presence::choice(args)?;
    let material = material(Path::new(guard_home)).ok_or(UNSIGNED)?;
    answer_signed(connection, &material, args)
}

/// [`answer`] with the integrity key already resolved.
pub(crate) fn answer_signed(
    connection: &Connection,
    material: &PolicyIntegrityMaterial,
    args: &Args,
) -> StoreResult<Value> {
    let id = args.str("review_id")?;
    let choice = presence::choice(args)?;
    let now = args.str("now")?;
    let transaction =
        rusqlite::Transaction::new_unchecked(connection, rusqlite::TransactionBehavior::Immediate)?;
    let Some(pending) = reviews::open(&transaction, id)? else {
        return Ok(json!({ "answered": false }));
    };
    if let Err(code) = presence::check(&transaction, args, &pending, choice, now)? {
        return Ok(json!({ "answered": false, "error": code }));
    }
    let Some(review) = reviews::answer(&transaction, material, id, choice, now)? else {
        return Ok(json!({ "answered": false }));
    };
    transaction.commit()?;
    Ok(json!({ "answered": true, "review": review }))
}

/// Replay the held effect an answered review names, when a live session in
/// this process still holds it and its answer releases it. Whether the
/// replay reached the remote. Runs with no store lock held.
pub(crate) fn replay(review: &Value) -> bool {
    let held = review.get("kind").and_then(Value::as_str) == Some("held");
    let digest = review.get("effectDigest").and_then(Value::as_str);
    held && digest.is_some_and(crate::guard_store_egress_session::complete_held)
}

#[cfg(test)]
#[path = "guard_store_effect_ops_tests.rs"]
mod tests;
