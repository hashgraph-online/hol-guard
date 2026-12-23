use guard_contracts::{
    compute_effect_digest, compute_effect_key, EffectBindingV1, EffectClassId, EffectPreviewV1,
    EffectReviewKindV1, EffectTier, PresenceChallengeV1, Sha256Hex,
};
use guard_egress_broker::HeldEffect;
use serde_json::Map;

use super::*;
use crate::guard_store_effect_ops::answer_signed;
use crate::guard_store_presence::tests::Device;
use crate::policy_integrity_resolver::PolicyIntegrityMaterial;

const NOW: &str = "2026-12-14T12:00:00+00:00";

fn hex(byte: char) -> Sha256Hex {
    Sha256Hex::try_from(byte.to_string().repeat(64)).unwrap()
}

fn material() -> PolicyIntegrityMaterial {
    PolicyIntegrityMaterial {
        raw_key: vec![9; 32],
        key_id: "test-key-9".to_owned(),
    }
}

/// A held force push of the synthetic payload `payload`.
fn held(payload: char) -> HeldEffect {
    let class = EffectClassId::try_from("git.push.force".to_owned()).unwrap();
    let key = compute_effect_key(&class, &hex('a'), None, &[]).unwrap();
    let digest = compute_effect_digest(&key, &hex(payload)).unwrap();
    HeldEffect {
        session: "session-a".to_owned(),
        kind: EffectReviewKindV1::Held,
        tier: EffectTier::HeldCrossing,
        binding: EffectBindingV1 { class, key, digest },
        preview: EffectPreviewV1::bounded("origin", "push", &[]),
    }
}

struct Store {
    directory: std::path::PathBuf,
    connection: Connection,
}

impl Store {
    fn new(tag: &str) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "guard-effect-presence-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let connection = Connection::open(directory.join("guard.db")).unwrap();
        Self {
            directory,
            connection,
        }
    }

    /// Record a held effect and return its review id.
    fn held(&self, payload: char) -> String {
        let effect = held(payload);
        reviews::record(&self.connection, None, &effect, NOW).unwrap();
        reviews::review_id(&effect.binding.digest)
    }

    fn pin(&self, device: &Device) -> String {
        presence::enroll(&self.connection, &device.public_key(), "Desktop", NOW).unwrap()
    }

    fn challenge(&self, id: &str, choice: &str) -> Value {
        let mut args = Map::new();
        args.insert("review_id".to_owned(), json!(id));
        args.insert("choice".to_owned(), json!(choice));
        challenge(&self.connection, &Args(&args)).unwrap()
    }

    fn answer(&self, id: &str, choice: &str, assertion: Option<Value>) -> Value {
        let mut args = Map::new();
        args.insert("review_id".to_owned(), json!(id));
        args.insert("choice".to_owned(), json!(choice));
        args.insert("now".to_owned(), json!(NOW));
        if let Some(assertion) = assertion {
            args.insert("presence".to_owned(), assertion);
        }
        answer_signed(&self.connection, &material(), &Args(&args)).unwrap()
    }

    fn pending(&self) -> usize {
        reviews::pending(&self.connection).unwrap().len()
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn signed(device: &Device, device_id: &str, challenge: &Value) -> Value {
    let challenge: PresenceChallengeV1 =
        serde_json::from_value(challenge["challenge"].clone()).unwrap();
    serde_json::to_value(device.sign(device_id, &challenge, unix_now().unwrap())).unwrap()
}

#[test]
fn a_held_review_is_answered_with_an_assertion_a_pinned_device_signed_for_it() {
    let store = Store::new("signed");
    let device = Device::new();
    let device_id = store.pin(&device);
    let id = store.held('b');
    let challenge = store.challenge(&id, "allow-once");
    assert_eq!(challenge["presenceRequired"], json!(true));
    assert_eq!(challenge["review"]["reviewId"], json!(id));
    let assertion = signed(&device, &device_id, &challenge);
    let answered = store.answer(&id, "allow-once", Some(assertion));
    assert_eq!(answered["answered"], json!(true), "{answered}");
    assert_eq!(store.pending(), 0);
}

#[test]
fn a_held_review_answered_without_presence_saves_nothing() {
    // GSB-T123: the route that answers cannot release a held class without
    // the assertion, password or not.
    let store = Store::new("missing");
    store.pin(&Device::new());
    let id = store.held('b');
    let answered = store.answer(&id, "always-allow", None);
    assert_eq!(
        answered,
        json!({ "answered": false, "error": "presence_required" })
    );
    let malformed = store.answer(&id, "always-allow", Some(json!({ "nonce": "n" })));
    assert_eq!(malformed["error"], json!("presence_assertion_invalid"));
    assert_eq!(store.pending(), 1);
}

#[test]
fn an_assertion_answers_only_the_choice_and_review_it_was_signed_for() {
    let store = Store::new("bound");
    let device = Device::new();
    let device_id = store.pin(&device);
    let first = store.held('b');
    let second = store.held('c');
    let once = store.challenge(&first, "allow-once");
    let assertion = signed(&device, &device_id, &once);
    // Allow once was confirmed; Always allow binds a wider identity.
    let widened = store.answer(&first, "always-allow", Some(assertion.clone()));
    assert_eq!(widened["error"], json!("presence_mismatch"));
    // Another held review is a different request and effect.
    let moved = store.answer(&second, "allow-once", Some(assertion.clone()));
    assert_eq!(moved["error"], json!("presence_mismatch"));
    assert_eq!(store.pending(), 2);
    // Refusals spent nothing: the confirmed answer still goes through once.
    let answered = store.answer(&first, "allow-once", Some(assertion));
    assert_eq!(answered["answered"], json!(true), "{answered}");
}

#[test]
fn a_replayed_assertion_releases_nothing() {
    let store = Store::new("replay");
    let device = Device::new();
    let device_id = store.pin(&device);
    let id = store.held('b');
    let challenge = store.challenge(&id, "allow-once");
    let assertion = signed(&device, &device_id, &challenge);
    assert_eq!(
        store.answer(&id, "allow-once", Some(assertion.clone()))["answered"],
        json!(true)
    );
    // The same effect held again gets a new review; the old assertion's
    // challenge is spent.
    let again = store.held('b');
    assert_eq!(again, id);
    let replayed = store.answer(&again, "allow-once", Some(assertion));
    assert_eq!(replayed["error"], json!("presence_challenge_unknown"));
    assert_eq!(store.pending(), 1);
}

#[test]
fn an_unpinned_or_revoked_device_cannot_answer() {
    let store = Store::new("devices");
    let pinned = Device::new();
    let pinned_id = store.pin(&pinned);
    let id = store.held('b');
    // A key the resident never pinned, claiming the pinned device's id.
    let stranger = Device::new();
    let challenge = store.challenge(&id, "allow-once");
    let forged = signed(&stranger, &pinned_id, &challenge);
    assert_eq!(
        store.answer(&id, "allow-once", Some(forged))["error"],
        json!("presence_signature")
    );
    // Its replacement is pinned first: the last device is never revoked.
    store.pin(&Device::new());
    assert!(presence::revoke(&store.connection, &pinned_id, NOW).unwrap());
    let revoked = signed(&pinned, &pinned_id, &challenge);
    assert_eq!(
        store.answer(&id, "allow-once", Some(revoked))["error"],
        json!("presence_device_unknown")
    );
    assert_eq!(store.pending(), 1);
}

#[test]
fn a_challenge_needs_a_pending_review_and_a_pinned_device() {
    let store = Store::new("challenge");
    let id = store.held('b');
    assert_eq!(
        store.challenge(&id, "allow-once")["error"],
        json!("presence_device_missing")
    );
    store.pin(&Device::new());
    assert_eq!(
        store.challenge("effect-000000000000000000000000", "allow-once")["error"],
        json!("effect_review_not_pending")
    );
    let mut args = Map::new();
    args.insert("review_id".to_owned(), json!(id));
    args.insert("choice".to_owned(), json!("allow-forever"));
    assert!(challenge(&store.connection, &Args(&args)).is_err());
}

#[test]
fn a_review_that_needs_no_presence_passes_the_check_without_one() {
    let store = Store::new("routine");
    let id = store.held('b');
    let mut review = reviews::open(&store.connection, &id).unwrap().unwrap();
    review.presence_required = false;
    let args = Map::new();
    assert_eq!(
        check(
            &store.connection,
            &Args(&args),
            &review,
            EffectChoiceV1::AllowOnce,
            NOW
        )
        .unwrap(),
        Ok(())
    );
}
