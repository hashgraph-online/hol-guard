use super::*;
use std::sync::atomic::AtomicUsize;

#[test]
fn temporarily_unreadable_pairing_does_not_ask_for_consent_again() {
    let home = tempfile::tempdir().unwrap();
    let read = || Pairing::read(home.path()).err().expect("no usable pairing");
    let db = rusqlite::Connection::open(home.path().join(crate::local_store_read::STORE_FILE_NAME))
        .unwrap();
    db.execute_batch(
        "CREATE TABLE sync_state (state_key TEXT PRIMARY KEY, payload_json TEXT NOT NULL)",
    )
    .unwrap();
    assert_eq!(read(), reconnect());
    let metadata = json!({"credentials_sha256": "a".repeat(64)});
    db.execute(
        "INSERT INTO sync_state VALUES ('oauth_local_credentials', ?1)",
        [metadata.to_string()],
    )
    .unwrap();
    assert_eq!(read(), unavailable());
}

#[test]
fn independent_cache_rejects_pair_reply_after_off_on_cycle() {
    use crate::guard_config_update::io::{LifecycleFile, WriteLock};
    let home = tempfile::tempdir().unwrap();
    let cache = Cache::new();
    let before = cache.generation_for(home.path()).unwrap();
    let writer = WriteLock::acquire(home.path()).unwrap();
    let kind = LifecycleFile::NetworkEpoch;
    writer.publish_lifecycle(kind, None, &[1; 32]).unwrap();
    let active = cache.generation_for(home.path()).unwrap();
    assert_ne!(active, before);
    assert_eq!(cache.generation_for(home.path()).unwrap(), active);
    writer
        .publish_lifecycle(kind, Some(&[1; 32]), &[2; 32])
        .unwrap();
    assert_ne!(cache.generation_for(home.path()).unwrap(), active);
    assert!(cache.check(active).is_err());
}

fn fixture(payload: &Value) -> String {
    format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(payload.to_string()),
        URL_SAFE_NO_PAD.encode([0; 64])
    )
}

fn context() -> (Pairing, Value, Value) {
    let mut payload = json!({
        "iss":ISSUER,"aud":"local-daemon","client_id":"guard-local-daemon",
        "scope":"guard:runtime.sync","authMethod":"device_code","exp":500,"iat":10,
        "cnf":{"jkt":"proof"},"machine":{"machineId":"machine","proofThumbprint":"proof"},
        "sub":"user","grant":{"grantId":"parent","scopeIds":["guard:runtime.sync"]},
        "workspace":{"workspaceId":"workspace"}
    });
    let ctx = json!({"issuer":ISSUER,"access_token":fixture(&payload),
        "dpop_key_material":{"public_jwk_thumbprint":"proof","public_jwk":{},"algorithm":"ES256","private_key_pem":"secret"}});
    let parent = Pairing::parse(ctx.as_object().unwrap().clone(), 100).unwrap();
    payload["aud"] = json!(oauth::RESOURCE);
    payload["authMethod"] = json!("token_exchange");
    payload["scope"] = json!(SCOPE);
    payload["grant"]["scopeIds"] = json!([SCOPE]);
    payload["iat"] = json!(100);
    payload["exp"] = json!(400);
    let response = json!({"access_token":fixture(&payload),"token_type":"DPoP",
        "issued_token_type":"urn:ietf:params:oauth:token-type:access_token","expires_in":300,"scope":SCOPE});
    (parent, payload, response)
}

#[test]
fn enrollment_billing_preview_exposes_only_bounded_identifiers() {
    let (pairing, _, _) = context();
    let owner = Owner {
        pairing,
        generation: 0,
    };
    assert_eq!(
        owner.billing_preview(),
        json!({"account_suffix":"user","workspace_suffix":"orkspace"})
    );
    assert_eq!(
        display_suffix(&json!("00000000-12345678")).unwrap(),
        "12345678"
    );
    assert!(display_suffix(&json!("bad\nname")).is_none());
    assert!(display_suffix(&json!("bad@id")).is_none());
}

#[test]
fn exchanged_token_must_match_the_live_pairing_and_exact_resource() {
    let (parent, payload, mut response) = context();
    assert!(parent
        .validate(response.to_string().as_bytes(), 101)
        .is_some());
    assert!(parent
        .validate(response.to_string().as_bytes(), 400)
        .is_none());
    for field in [
        "/iss",
        "/aud",
        "/authMethod",
        "/scope",
        "/client_id",
        "/sub",
        "/workspace/workspaceId",
        "/machine/machineId",
        "/machine/proofThumbprint",
        "/grant/grantId",
        "/grant/scopeIds/0",
        "/cnf/jkt",
    ] {
        let mut changed = payload.clone();
        *changed.pointer_mut(field).unwrap() = json!("other");
        response["access_token"] = json!(fixture(&changed));
        assert!(
            parent
                .validate(response.to_string().as_bytes(), 101)
                .is_none(),
            "{field}"
        );
    }
}

#[test]
fn response_cannot_extend_expiry_or_supply_a_refresh_credential() {
    let (mut parent, _, response) = context();
    for (key, value) in [
        ("token_type", json!("Bearer")),
        ("expires_in", json!(301)),
        ("scope", json!("network:relay")),
        ("refresh_token", json!("unexpected")),
        ("issued_token_type", json!("other")),
    ] {
        let mut changed = response.clone();
        changed[key] = value;
        assert!(
            parent
                .validate(changed.to_string().as_bytes(), 101)
                .is_none(),
            "{key}"
        );
    }
    parent.expires = 399;
    assert!(parent
        .validate(response.to_string().as_bytes(), 101)
        .is_none());
}

fn grant(binding: Binding) -> Grant {
    Grant {
        token: Zeroizing::new("derived".into()),
        binding,
        expires: chrono::Utc::now().timestamp() + 120,
    }
}

#[test]
fn simultaneous_requests_share_only_the_same_binding() {
    let cache = Cache::new();
    let calls = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                cache
                    .get(0, [1; 32], || {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(grant([1; 32]))
                    })
                    .unwrap();
            });
        }
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(cache.get(0, [2; 32], || Err(reconnect())).is_err());
    assert!(cache.grant.lock().unwrap().is_none());
}

#[test]
fn disable_during_exchange_discards_the_answer_and_old_waiters() {
    let cache = Cache::new();
    assert!(cache
        .get(0, [1; 32], || {
            cache.clear();
            Ok(grant([1; 32]))
        })
        .is_err());
    assert!(cache.grant.lock().unwrap().is_none());
    assert!(cache.get(0, [1; 32], || panic!("stale waiter")).is_err());
    assert!(cache.get(1, [1; 32], || Ok(grant([1; 32]))).is_ok());
}
