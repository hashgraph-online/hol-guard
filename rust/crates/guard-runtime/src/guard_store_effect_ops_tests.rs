use std::path::PathBuf;

use guard_contracts::{
    compute_effect_digest, compute_effect_key, EffectBindingV1, EffectClassId, EffectPreviewV1,
    EffectReviewKindV1, EffectTier, Sha256Hex,
};
use serde_json::{json, Map};

use super::*;

fn held() -> HeldEffect {
    let class = EffectClassId::try_from("git.push.protected".to_owned()).unwrap();
    let target = Sha256Hex::try_from("a".repeat(64)).unwrap();
    let key = compute_effect_key(&class, &target, None, &[]).unwrap();
    let digest =
        compute_effect_digest(&key, &Sha256Hex::try_from("b".repeat(64)).unwrap()).unwrap();
    HeldEffect {
        session: "session-a".to_owned(),
        kind: EffectReviewKindV1::Held,
        tier: EffectTier::HeldCrossing,
        binding: EffectBindingV1 { class, key, digest },
        preview: EffectPreviewV1::bounded("origin", "push", &[]),
    }
}

fn home(tag: &str) -> PathBuf {
    let home = std::env::temp_dir().join(format!("guard-effect-ops-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    home
}

#[test]
fn a_home_without_an_integrity_key_releases_nothing_but_still_records_the_review() {
    // S7: a releaser that cannot verify an answer holds the effect.
    let home = home("unsigned");
    let releaser = StoreRelease::new(&home);
    let effect = held();
    assert_eq!(releaser.release(&effect), Release::Ask);
    releaser.ask(&effect);
    let connection = Connection::open(home.join("guard.db")).unwrap();
    let listed = list(&connection).unwrap();
    assert_eq!(listed["reviews"].as_array().unwrap().len(), 1);
    assert_eq!(
        listed["reviews"][0]["choices"],
        json!(["allow-once", "always-allow"])
    );
    // An answer cannot be saved without the key to sign it.
    let mut args = Map::new();
    args.insert(
        "review_id".to_owned(),
        listed["reviews"][0]["reviewId"].clone(),
    );
    args.insert("choice".to_owned(), json!("always-allow"));
    args.insert("now".to_owned(), json!("2026-12-14T12:00:00+00:00"));
    let answered = answer(&connection, home.to_str().unwrap(), &Args(&args));
    assert!(matches!(
        answered,
        Err(StoreError::Invalid("effect_decision_unsigned"))
    ));
    assert!(decisions(&connection).unwrap()["decisions"]
        .as_array()
        .unwrap()
        .is_empty());
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn a_releaser_whose_store_cannot_open_holds_the_effect() {
    let home = home("missing").join("absent");
    let releaser = StoreRelease::new(&home);
    assert_eq!(releaser.release(&held()), Release::Ask);
    releaser.ask(&held());
    assert!(!home.join("guard.db").exists());
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

#[test]
fn failed_settlement_retains_the_answer_without_holding_the_recovery_gate() {
    use crate::hook_evidence_store_gate::try_recovery_storage_gate;

    let home = tempfile::tempdir().unwrap();
    let releaser = StoreRelease::new(home.path());
    let effect = held();
    let digest = effect.binding.digest.as_str().to_owned();
    let (gate, connection) = releaser.connect().unwrap();
    releaser.spent.lock().unwrap().insert(
        digest.clone(),
        PendingSettlement {
            answer: vec![rusqlite::types::Value::Integer(1)],
            store: Some((connection, gate)),
        },
    );

    assert!(try_recovery_storage_gate(home.path()).is_err());
    releaser.settled(&effect, false);
    let spent = releaser.spent.lock().unwrap();
    assert!(spent
        .get(&digest)
        .is_some_and(|entry| entry.store.is_none()));
    drop(try_recovery_storage_gate(home.path()).unwrap());
}

#[test]
fn a_releaser_is_attended_unless_the_gate_marks_the_host_unattended() {
    // GSB-T125: the broker refuses instead of asking only when told to.
    let home = home("unattended");
    assert!(!StoreRelease::new(&home).unattended());
    assert!(!StoreRelease::new(&home).with_unattended(false).unattended());
    let releaser = StoreRelease::new(&home).with_unattended(true);
    assert!(releaser.unattended());
    // Being unattended does not change what the store itself releases.
    assert_eq!(releaser.release(&held()), Release::Ask);
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn an_unknown_choice_is_refused() {
    let home = home("choice");
    let connection = Connection::open(home.join("guard.db")).unwrap();
    let mut args = Map::new();
    args.insert("review_id".to_owned(), json!("effect-0"));
    args.insert("choice".to_owned(), json!("allow-forever"));
    args.insert("now".to_owned(), json!("2026-12-14T12:00:00+00:00"));
    assert!(answer(&connection, home.to_str().unwrap(), &Args(&args)).is_err());
    let _ = std::fs::remove_dir_all(home);
}
