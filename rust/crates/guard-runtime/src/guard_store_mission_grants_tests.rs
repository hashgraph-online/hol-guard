use std::path::PathBuf;

use base64ct::{Base64UrlUnpadded, Encoding};
use guard_contracts::{compute_effect_digest, compute_effect_key, PresenceChallengeV1};

use super::*;
use crate::encrypted_secret_store::EncryptedFileSecretStore;
use crate::guard_store_presence::tests::Device;
use crate::guard_store_wfcap_contract::validate_binding;
use crate::policy_integrity_resolver::{build_scoped_secret_ref, POLICY_INTEGRITY_KEY_REF};

const AT: &str = "2026-12-14T12:00:00+00:00";

fn hex(byte: char) -> Sha256Hex {
    Sha256Hex::try_from(byte.to_string().repeat(64)).unwrap()
}

fn class(id: &str) -> EffectClassId {
    EffectClassId::try_from(id.to_owned()).unwrap()
}

/// The binding of one effect of `class` on target `target` with payload
/// `payload`. The grant names the effect key.
fn effect(id: &str, target: char, payload: char) -> EffectBindingV1 {
    let class = class(id);
    let key = compute_effect_key(&class, &hex(target), None, &[]).unwrap();
    let digest = compute_effect_digest(&key, &hex(payload)).unwrap();
    EffectBindingV1 { class, key, digest }
}

fn grant_for(effect: &EffectBindingV1, uses: u32) -> MissionGrantV1 {
    MissionGrantV1 {
        class: effect.class.clone(),
        target: effect.key.clone(),
        uses,
        expires_at: unix_now().unwrap() + 3600,
    }
}

struct Home {
    directory: PathBuf,
    connection: Connection,
    device: Device,
    device_id: String,
}

impl Home {
    /// A Guard home with a pinned device and, when `keyed`, a vault key.
    fn new(tag: &str, keyed: bool) -> Self {
        let directory =
            std::env::temp_dir().join(format!("guard-mission-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let directory = crate::test_paths::real(directory);
        #[cfg(windows)]
        crate::resident_state::protect_windows_private_path(&directory, true, &directory).unwrap();
        if keyed {
            let key: Vec<u8> = (0u8..32).collect();
            let key_ref = build_scoped_secret_ref(POLICY_INTEGRITY_KEY_REF, &directory);
            let mut vault = EncryptedFileSecretStore::new(&directory);
            vault
                .set_secret(&key_ref, &Base64UrlUnpadded::encode_string(&key))
                .unwrap();
            // A Linux home keeps its key in the vault only when it says so.
            vault
                .set_secret(&format!("hol-guard:fallback-preferred:{key_ref}"), "1")
                .unwrap();
        }
        let connection = Connection::open(directory.join("guard.db")).unwrap();
        // Every Guard store has the migration ledger the capability schema
        // records itself in, and the event log its receipts link to.
        connection
            .execute_batch(
                "create table schema_migrations (version integer primary key, \
                 applied_at text not null); \
                 create table guard_events (event_id integer primary key autoincrement, \
                 event_name text not null, payload_json text not null, \
                 occurred_at text not null);",
            )
            .unwrap();
        let device = Device::new();
        let device_id = presence::enroll(&connection, &device.public_key(), "Desktop", AT).unwrap();
        Self {
            directory,
            connection,
            device,
            device_id,
        }
    }

    fn home(&self) -> &str {
        self.directory.to_str().unwrap()
    }

    fn challenge(&self, grant: &MissionGrantV1) -> Value {
        let mut args = Map::new();
        args.insert("grant".to_owned(), serde_json::to_value(grant).unwrap());
        challenge(&self.connection, &Args(&args)).unwrap()
    }

    fn issue(&self, grant: &MissionGrantV1, challenge: &Value, assertion: Option<Value>) -> Value {
        let mut args = Map::new();
        args.insert("grant".to_owned(), serde_json::to_value(grant).unwrap());
        args.insert(
            "request_id".to_owned(),
            challenge["challenge"]["requestId"].clone(),
        );
        if let Some(assertion) = assertion {
            args.insert("presence".to_owned(), assertion);
        }
        issue(&self.connection, self.home(), &Args(&args)).unwrap()
    }

    fn signed(&self, challenge: &Value) -> Value {
        let challenge: PresenceChallengeV1 =
            serde_json::from_value(challenge["challenge"].clone()).unwrap();
        let assertion = self
            .device
            .sign(&self.device_id, &challenge, unix_now().unwrap());
        serde_json::to_value(assertion).unwrap()
    }

    /// Issue `grant` the way the approval center does: a challenge, then an
    /// assertion the pinned device signed for it.
    fn granted(&self, grant: &MissionGrantV1) -> Value {
        let challenge = self.challenge(grant);
        let assertion = self.signed(&challenge);
        self.issue(grant, &challenge, Some(assertion))
    }

    fn consume(&self, effect: &EffectBindingV1) -> Option<String> {
        consume(&self.connection, &self.directory, effect)
    }

    fn revoke(&self, id: &str) -> Value {
        let mut args = Map::new();
        args.insert("grant_id".to_owned(), json!(id));
        revoke(&self.connection, self.home(), &Args(&args)).unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn a_grant_binding_is_a_valid_capability_binding() {
    let effect = effect("git.push.force", 'a', 'b');
    assert!(validate_binding(&binding(&effect.class, &effect.key)).is_ok());
}

#[test]
fn only_a_held_crossing_class_can_be_granted() {
    let now = unix_now().unwrap();
    let held = grant_for(&effect("package.publish.registry", 'a', 'b'), 1);
    assert_eq!(grantable(&held, now), Ok(()));
    let denied = grant_for(&effect("git.push.known-secret", 'a', 'b'), 1);
    assert_eq!(grantable(&denied, now), Err("mission_grant_class_not_held"));
    let routine = grant_for(&effect("git.push.routine", 'a', 'b'), 1);
    assert_eq!(
        grantable(&routine, now),
        Err("mission_grant_class_not_held")
    );
    let unknown = grant_for(&effect("unknown", 'a', 'b'), 1);
    assert_eq!(grantable(&unknown, now), Err("mission_grant_unknown_class"));
    let mut long = grant_for(&effect("git.push.force", 'a', 'b'), 1);
    long.expires_at = now + 2 * 24 * 60 * 60;
    assert_eq!(grantable(&long, now), Err("mission_grant_expiry"));
}

#[test]
fn a_grant_is_issued_only_with_an_assertion_signed_for_its_exact_terms() {
    let home = Home::new("issue", true);
    let effect = effect("package.publish.registry", 'a', 'b');
    let grant = grant_for(&effect, 1);
    let challenge = home.challenge(&grant);
    // No assertion: nothing is issued, and the challenge stays open.
    let refused = home.issue(&grant, &challenge, None);
    assert_eq!(refused["issued"], json!(false));
    assert_eq!(refused["error"], json!("presence_required"));
    // An assertion signed for one use does not issue three.
    let assertion = home.signed(&challenge);
    let mut wider = grant.clone();
    wider.uses = 3;
    let mismatch = home.issue(&wider, &challenge, Some(assertion.clone()));
    assert_eq!(mismatch["issued"], json!(false), "{mismatch}");
    assert!(home.consume(&effect).is_none());
    let issued = home.issue(&grant, &challenge, Some(assertion.clone()));
    assert_eq!(issued["issued"], json!(true), "{issued}");
    // The assertion was spent with its challenge.
    let replayed = home.issue(&grant, &challenge, Some(assertion));
    assert_eq!(replayed["issued"], json!(false));
    let listed = list(&home.connection).unwrap();
    assert_eq!(listed["grants"].as_array().unwrap().len(), 1);
}

#[test]
fn a_grant_releases_only_its_exact_class_and_target_for_its_use_count() {
    let home = Home::new("consume", true);
    let effect = effect("package.publish.registry", 'a', 'b');
    let issued = home.granted(&grant_for(&effect, 2));
    assert_eq!(issued["issued"], json!(true), "{issued}");
    let id = issued["grantId"].as_str().unwrap().to_owned();
    // Another target, or another class on the same target, is not covered.
    assert!(home
        .consume(&self::effect("package.publish.registry", 'c', 'b'))
        .is_none());
    assert!(home
        .consume(&self::effect("git.push.force", 'a', 'b'))
        .is_none());
    // Two uses, each a different payload on the granted target.
    assert_eq!(home.consume(&effect).as_deref(), Some(id.as_str()));
    let second = self::effect("package.publish.registry", 'a', 'd');
    assert_eq!(home.consume(&second).as_deref(), Some(id.as_str()));
    assert!(home.consume(&effect).is_none());
    let listed = list(&home.connection).unwrap();
    assert_eq!(listed["grants"][0]["used"], json!(2));
}

#[test]
fn a_revoked_grant_releases_nothing() {
    let home = Home::new("revoke", true);
    let effect = effect("git.push.force", 'a', 'b');
    let issued = home.granted(&grant_for(&effect, 3));
    let id = issued["grantId"].as_str().unwrap().to_owned();
    assert_eq!(home.revoke(&id)["revoked"], json!(true));
    assert!(home.consume(&effect).is_none());
    assert_eq!(
        list(&home.connection).unwrap()["grants"][0]["revoked"],
        json!(true)
    );
    assert_eq!(
        home.revoke("mg-absent")["error"],
        json!("mission_grant_not_found")
    );
}

#[test]
fn a_home_without_a_vault_key_issues_and_releases_nothing() {
    // S7: without the key that signs a grant, nothing is issued.
    let home = Home::new("unkeyed", false);
    let effect = effect("git.push.force", 'a', 'b');
    let issued = home.granted(&grant_for(&effect, 1));
    assert_eq!(issued["issued"], json!(false));
    assert_eq!(issued["error"], json!("capability_key_unavailable"));
    assert!(home.consume(&effect).is_none());
}

#[test]
fn a_challenge_needs_a_pinned_device_and_a_grantable_class() {
    let home = Home::new("challenge", true);
    let denied = grant_for(&effect("outside-root.secret.blocked", 'a', 'b'), 1);
    assert_eq!(
        home.challenge(&denied)["error"],
        json!("mission_grant_class_not_held")
    );
    let directory =
        std::env::temp_dir().join(format!("guard-mission-nodevice-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let connection = Connection::open(directory.join("guard.db")).unwrap();
    let mut args = Map::new();
    let grant = grant_for(&effect("git.push.force", 'a', 'b'), 1);
    args.insert("grant".to_owned(), serde_json::to_value(&grant).unwrap());
    let refused = challenge(&connection, &Args(&args)).unwrap();
    assert_eq!(refused["error"], json!("presence_device_missing"));
    let _ = std::fs::remove_dir_all(&directory);
}
