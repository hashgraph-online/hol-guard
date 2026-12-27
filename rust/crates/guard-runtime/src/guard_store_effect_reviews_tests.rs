use std::path::PathBuf;

use guard_contracts::{
    compute_effect_digest, compute_effect_key, EffectBindingV1, EffectChoiceV1, EffectClassId,
    EffectPreviewV1, EffectReviewKindV1, EffectTier, Sha256Hex,
};
use guard_egress_broker::{HeldEffect, Release};
use rusqlite::Connection;

use super::*;

const NOW: &str = "2026-12-14T12:00:00+00:00";

fn hex(byte: char) -> Sha256Hex {
    Sha256Hex::try_from(byte.to_string().repeat(64)).unwrap()
}

fn material(byte: u8) -> PolicyIntegrityMaterial {
    PolicyIntegrityMaterial {
        raw_key: vec![byte; 32],
        key_id: format!("test-key-{byte}"),
    }
}

/// The binding of an effect of `class` on the synthetic target `target`
/// with the payload `payload`.
fn binding(class: &str, target: char, payload: char) -> EffectBindingV1 {
    let class = EffectClassId::try_from(class.to_owned()).unwrap();
    let key = compute_effect_key(&class, &hex(target), None, &[]).unwrap();
    let digest = compute_effect_digest(&key, &hex(payload)).unwrap();
    EffectBindingV1 { class, key, digest }
}

fn held(binding: EffectBindingV1, tier: EffectTier) -> HeldEffect {
    HeldEffect {
        session: "session-a".to_owned(),
        kind: EffectReviewKindV1::Held,
        tier,
        binding,
        preview: EffectPreviewV1::bounded(
            "origin",
            "push",
            &["refs/heads/feature-a -> refs/heads/main".to_owned()],
        ),
    }
}

struct Store {
    path: PathBuf,
    connection: Connection,
}

impl Store {
    fn new(tag: &str) -> Self {
        let directory =
            std::env::temp_dir().join(format!("guard-effect-reviews-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("guard.db");
        let connection = Connection::open(&path).unwrap();
        Self { path, connection }
    }

    /// The same store as a restarted resident sees it.
    fn reopened(&self) -> Connection {
        Connection::open(&self.path).unwrap()
    }

    /// Record `effect` and answer its review with `choice`.
    fn answered(&self, effect: &HeldEffect, choice: EffectChoiceV1) -> EffectReviewV1 {
        record(&self.connection, Some(&material(7)), effect, NOW).unwrap();
        answer(
            &self.connection,
            &material(7),
            &review_id(&effect.binding.digest),
            choice,
            NOW,
        )
        .unwrap()
        .unwrap()
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        if let Some(directory) = self.path.parent() {
            let _ = std::fs::remove_dir_all(directory);
        }
    }
}

#[test]
fn an_unanswered_effect_is_recorded_once_with_both_choices_narrowest_first() {
    let store = Store::new("recorded");
    let effect = held(
        binding("git.push.protected", 'a', 'b'),
        EffectTier::HeldCrossing,
    );
    assert_eq!(
        release(&store.connection, &material(7), &effect.binding)
            .unwrap()
            .0,
        Release::Ask
    );
    assert!(record(&store.connection, Some(&material(7)), &effect, NOW).unwrap());
    // Held again while pending: the same review, and nobody is told twice.
    assert!(!record(&store.connection, Some(&material(7)), &effect, NOW).unwrap());
    let reviews = pending(&store.connection).unwrap();
    assert_eq!(reviews.len(), 1);
    let review = &reviews[0];
    assert_eq!(review.choices, EffectChoiceV1::ALL);
    assert_eq!(review.preselected, EffectChoiceV1::AllowOnce);
    assert!(review.presence_required);
    // The card shows the effect from the staged data, never a command.
    assert_eq!(review.preview.destination, "origin");
    assert_eq!(
        review.preview.items,
        ["refs/heads/feature-a -> refs/heads/main"]
    );
    assert!(!review.migrated);
}

#[test]
fn always_allow_is_honored_on_every_later_call_and_after_a_restart() {
    // D5: an answered key is never asked again until it is removed.
    let store = Store::new("always");
    let first = held(
        binding("git.push.protected", 'a', 'b'),
        EffectTier::HeldCrossing,
    );
    store.answered(&first, EffectChoiceV1::AlwaysAllow);
    assert!(pending(&store.connection).unwrap().is_empty());
    let later = binding("git.push.protected", 'a', 'c');
    for _ in 0..3 {
        assert_eq!(
            release(&store.connection, &material(7), &later).unwrap().0,
            Release::Always
        );
    }
    let restarted = store.reopened();
    assert_eq!(
        release(&restarted, &material(7), &later).unwrap().0,
        Release::Always
    );
    // Removing the answer is what asks again.
    let saved = decisions(&store.connection).unwrap();
    assert_eq!(saved.len(), 1);
    let id = saved[0]["decisionId"].as_str().unwrap();
    assert!(remove(&store.connection, id).unwrap());
    assert_eq!(
        release(&store.connection, &material(7), &later).unwrap().0,
        Release::Ask
    );
}

#[test]
fn a_changed_identity_is_asked_about_again() {
    // D5: the key binds the target; another target is another effect.
    let store = Store::new("identity");
    let effect = held(
        binding("git.push.protected", 'a', 'b'),
        EffectTier::HeldCrossing,
    );
    store.answered(&effect, EffectChoiceV1::AlwaysAllow);
    let elsewhere = binding("git.push.protected", 'd', 'b');
    assert_eq!(
        release(&store.connection, &material(7), &elsewhere)
            .unwrap()
            .0,
        Release::Ask
    );
}

#[test]
fn allow_once_is_spent_by_the_one_digest_it_names() {
    let store = Store::new("once");
    let effect = held(
        binding("git.push.protected", 'a', 'b'),
        EffectTier::HeldCrossing,
    );
    store.answered(&effect, EffectChoiceV1::AllowOnce);
    let other = binding("git.push.protected", 'a', 'c');
    assert_eq!(
        release(&store.connection, &material(7), &other).unwrap().0,
        Release::Ask
    );
    assert_eq!(
        release(&store.connection, &material(7), &effect.binding)
            .unwrap()
            .0,
        Release::Once
    );
    assert_eq!(
        release(&store.connection, &material(7), &effect.binding)
            .unwrap()
            .0,
        Release::Ask
    );
    // The same effect attempted again is asked about again.
    record(&store.connection, Some(&material(7)), &effect, NOW).unwrap();
    assert_eq!(pending(&store.connection).unwrap().len(), 1);
}

#[test]
fn always_allow_on_a_routine_key_never_covers_a_held_variant_on_the_same_target() {
    // T116: the class is part of the key, so the same remote and the same
    // payload under a held class are a different effect.
    let store = Store::new("variant");
    // A routine tier raises no review; its answer can only be saved.
    let routine = binding("git.push.routine", 'a', 'b');
    assert!(record(
        &store.connection,
        Some(&material(7)),
        &held(routine.clone(), EffectTier::RoutineCrossing),
        NOW
    )
    .is_err());
    let always = EffectDecisionV1 {
        choice: EffectChoiceV1::AlwaysAllow,
        class: routine.class.clone(),
        key: routine.key.clone(),
        digest: None,
    };
    ensure(&store.connection).unwrap();
    save(&store.connection, &material(7), &always, NOW).unwrap();
    assert_eq!(
        release(&store.connection, &material(7), &routine)
            .unwrap()
            .0,
        Release::Always
    );
    for class in [
        "git.push.force",
        "git.push.protected",
        "git.push.delete-ref",
    ] {
        assert_eq!(
            release(&store.connection, &material(7), &binding(class, 'a', 'b'))
                .unwrap()
                .0,
            Release::Ask,
            "{class}"
        );
    }
}

#[test]
fn an_answer_whose_signature_does_not_verify_covers_nothing() {
    let store = Store::new("forged");
    let effect = held(
        binding("git.push.protected", 'a', 'b'),
        EffectTier::HeldCrossing,
    );
    store.answered(&effect, EffectChoiceV1::AlwaysAllow);
    // Another install's key verifies nothing saved under this one.
    assert_eq!(
        release(&store.connection, &material(9), &effect.binding)
            .unwrap()
            .0,
        Release::Ask
    );
    // A row rewritten to another key no longer verifies.
    let forged = binding("git.push.protected", 'e', 'b');
    store
        .connection
        .execute(
            "update guard_effect_decisions set effect_key = ?1",
            [forged.key.as_str()],
        )
        .unwrap();
    assert_eq!(
        release(&store.connection, &material(7), &forged).unwrap().0,
        Release::Ask
    );
}

#[test]
fn a_saved_command_approval_that_reaches_a_held_class_is_asked_about_once_more() {
    // T114: the first held review is marked as the migration re-ask; its
    // answer is saved under the effect key and ends the migration.
    let store = Store::new("migration");
    store
        .connection
        .execute_batch(
            "create table policy_decisions (decision_id integer primary key, harness text, \
             scope text, artifact_id text, action text, expires_at text); \
             create table approval_requests (harness text, artifact_id text, \
             raw_command_text text); \
             insert into policy_decisions (harness, scope, artifact_id, action) \
             values ('codex', 'artifact', 'codex:native-pretool:example', 'allow'); \
             insert into approval_requests values ('codex', 'codex:native-pretool:example', \
             'git push origin feature-a');",
        )
        .unwrap();
    let web = held(
        binding("web.read.bounded", 'a', 'b'),
        EffectTier::HeldCrossing,
    );
    record(&store.connection, Some(&material(7)), &web, NOW).unwrap();
    let push = held(
        binding("git.push.protected", 'a', 'b'),
        EffectTier::HeldCrossing,
    );
    record(&store.connection, Some(&material(7)), &push, NOW).unwrap();
    let reviews = pending(&store.connection).unwrap();
    let mut migrated: Vec<_> = reviews
        .iter()
        .map(|review| (review.effect_class.as_str(), review.migrated))
        .collect();
    migrated.sort_unstable();
    assert_eq!(
        migrated,
        [("git.push.protected", true), ("web.read.bounded", false)]
    );
    let answered = answer(
        &store.connection,
        &material(7),
        &review_id(&push.binding.digest),
        EffectChoiceV1::AlwaysAllow,
        NOW,
    )
    .unwrap()
    .unwrap();
    assert!(answered.migrated);
    assert_eq!(
        release(&store.connection, &material(7), &push.binding)
            .unwrap()
            .0,
        Release::Always
    );
    let next = held(
        binding("git.push.protected", 'f', 'b'),
        EffectTier::HeldCrossing,
    );
    record(&store.connection, Some(&material(7)), &next, NOW).unwrap();
    let next_review = pending(&store.connection)
        .unwrap()
        .into_iter()
        .find(|review| review.effect_digest == next.binding.digest)
        .unwrap();
    assert!(!next_review.migrated);
}

#[test]
fn a_store_without_reviews_lists_nothing_and_writes_nothing() {
    let store = Store::new("empty");
    assert!(pending(&store.connection).unwrap().is_empty());
    assert!(decisions(&store.connection).unwrap().is_empty());
    let tables: i64 = store
        .connection
        .query_row("select count(*) from sqlite_master", [], |row| row.get(0))
        .unwrap();
    assert_eq!(tables, 0);
}

#[test]
fn answering_a_review_that_is_not_pending_saves_nothing() {
    let store = Store::new("unknown");
    assert!(answer(
        &store.connection,
        &material(7),
        "effect-000000000000000000000000",
        EffectChoiceV1::AlwaysAllow,
        NOW,
    )
    .unwrap()
    .is_none());
    assert!(decisions(&store.connection).unwrap().is_empty());
}

#[test]
fn a_stale_ask_does_not_reopen_a_review_a_saved_answer_covers() {
    let store = Store::new("stale-ask");
    let effect = held(
        binding("git.push.protected", 'a', 'b'),
        EffectTier::HeldCrossing,
    );
    store.answered(&effect, EffectChoiceV1::AlwaysAllow);
    // Another session read `Ask` before the answer was saved.
    assert!(!record(&store.connection, Some(&material(7)), &effect, NOW).unwrap());
    assert!(pending(&store.connection).unwrap().is_empty());
    // A spent Allow once covers nothing, so the next hold asks again.
    let once = held(
        binding("git.push.protected", 'c', 'd'),
        EffectTier::HeldCrossing,
    );
    store.answered(&once, EffectChoiceV1::AllowOnce);
    assert!(!record(&store.connection, Some(&material(7)), &once, NOW).unwrap());
    assert_eq!(
        release(&store.connection, &material(7), &once.binding)
            .unwrap()
            .0,
        Release::Once
    );
    assert!(record(&store.connection, Some(&material(7)), &once, NOW).unwrap());
}

#[test]
fn always_allow_closes_every_pending_review_under_its_key() {
    let store = Store::new("always-closes");
    let effect = |target, payload| {
        held(
            binding("git.push.protected", target, payload),
            EffectTier::HeldCrossing,
        )
    };
    let (first, second, third) = (effect('a', 'b'), effect('a', 'e'), effect('a', '9'));
    let elsewhere = effect('f', 'e');
    for held in [&second, &third, &elsewhere] {
        record(&store.connection, Some(&material(7)), held, NOW).unwrap();
    }
    // Allow once leaves the other digests under the same key on offer.
    store.answered(&first, EffectChoiceV1::AllowOnce);
    assert_eq!(pending(&store.connection).unwrap().len(), 3);
    let id = review_id(&second.binding.digest);
    answer(
        &store.connection,
        &material(7),
        &id,
        EffectChoiceV1::AlwaysAllow,
        NOW,
    )
    .unwrap()
    .unwrap();
    let left = pending(&store.connection).unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].effect_digest, elsewhere.binding.digest);
}

#[test]
fn a_spent_allow_once_put_back_as_signed_releases_its_digest_once_more() {
    // A release that never reached the remote gives its answer back.
    let store = Store::new("restore-once");
    let once = held(
        binding("git.push.protected", 'e', 'f'),
        EffectTier::HeldCrossing,
    );
    store.answered(&once, EffectChoiceV1::AllowOnce);
    let (released, spent) = release(&store.connection, &material(7), &once.binding).unwrap();
    assert_eq!(released, Release::Once);
    let again = || {
        release(&store.connection, &material(7), &once.binding)
            .unwrap()
            .0
    };
    assert_eq!(again(), Release::Ask);
    crate::guard_store_effect_ops::restore(&store.connection, &spent.unwrap()).unwrap();
    assert_eq!(again(), Release::Once);
    assert_eq!(again(), Release::Ask);
}

#[test]
fn a_backlog_of_old_holds_never_hides_the_newest_review() {
    let store = Store::new("backlog");
    let digits: Vec<char> = "0123456789abcdef".chars().collect();
    let mut last = None;
    for (index, (target, payload)) in digits
        .iter()
        .flat_map(|t| digits.iter().map(move |p| (*t, *p)))
        .take(101)
        .enumerate()
    {
        let effect = held(
            binding("git.push.protected", target, payload),
            EffectTier::HeldCrossing,
        );
        record(
            &store.connection,
            Some(&material(7)),
            &effect,
            &format!("2026-12-14T12:{:02}:{:02}+00:00", index / 60, index % 60),
        )
        .unwrap();
        last = Some(effect.binding.digest);
    }
    let listed = pending(&store.connection).unwrap();
    assert_eq!(listed.len(), 100);
    // Still oldest first, and the one held last is on the list.
    assert_eq!(listed.last().map(|r| r.effect_digest.clone()), last);
}
