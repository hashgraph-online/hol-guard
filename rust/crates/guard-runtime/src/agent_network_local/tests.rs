use super::agents::transition_context;
#[cfg(feature = "agent_network_mls")]
use super::core::create_enabled;
use super::core::{
    fresh, invite_public_key, invite_public_key_fingerprint, invite_signature,
    invite_signing_bytes, load, now, save,
};
use super::delivery::{audit_event, record_envelope, transition_hook_effect};
use super::*;
use tempfile::tempdir;

#[cfg(feature = "agent_network_mls")]
#[test]
fn adding_a_local_app_is_idempotent_and_never_grants_a_sender_key() {
    use super::agents::{register_enabled, review_enabled};
    let dir = tempdir().unwrap();
    let home = dir.path();
    let (_, created) = create_enabled(home, &json!({"display_name":"Lab"}));
    let id = created["network_id"].as_str().unwrap();
    let reference = network_status::device_reference(&load(home), id).unwrap();
    let mut input = json!({"device_ref":reference, "network_id":id, "local_app":"claude-code"});
    let (status, added) = register_enabled(home, &input);
    assert_eq!(status, 201);
    let agent = added["agent_id"].as_str().unwrap();
    input["local_app"] = json!("claude");
    assert_eq!(register_enabled(home, &input).1["agent_id"], agent);
    let state = load(home);
    assert_eq!(state.agents.len(), 1);
    assert_eq!(state.agents[0].state, "local");
    assert!(state.agents[0].public_key.is_none());
    assert!(state.enrollments.is_empty());
    for action in ["approve", "pause"] {
        assert_eq!(review_enabled(home, agent, action, &json!({})).0, 409);
    }
    input["device_ref"] = json!("device:stale");
    assert_eq!(register_enabled(home, &input).0, 409);
    input["local_app"] = json!("../unknown");
    assert_eq!(register_enabled(home, &input).0, 400);
    assert_eq!(review_enabled(home, agent, "revoke", &json!({})).0, 200);
    assert!(load(home).agents.is_empty());
}

#[cfg(feature = "agent_network_mls")]
#[test]
fn pairing_retry_requires_the_original_identity_and_a_live_registration() {
    use super::agents::{register_enabled, review_enabled};
    let dir = tempdir().unwrap();
    let home = dir.path();
    let (status, network) = create_enabled(home, &json!({"display_name":"Studio"}));
    assert_eq!(status, 201);
    let request = |key: [u8; 32]| {
        json!({
            "network_id":network["network_id"], "agent_id":"device-a",
            "display_name":"River", "provider":"other",
            "capability_digest":"a".repeat(64),
            "public_key":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key),
            "fingerprint_sha256":hex::encode(Sha256::digest(key))
        })
    };
    let original = request([1; 32]);
    assert_eq!(register_enabled(home, &original).0, 201);
    let before = load(home).revision.get();
    let (status, retry) = register_enabled(home, &original);
    assert_eq!(status, 202);
    assert_eq!(retry["deduplicated"], true);
    assert_eq!(register_enabled(home, &request([2; 32])).0, 409);
    for (field, value) in [
        ("capability_digest", json!("b".repeat(64))),
        ("provider", json!("api")),
        ("display_name", json!("Studio")),
    ] {
        let mut changed = original.clone();
        changed[field] = value;
        assert_eq!(register_enabled(home, &changed).0, 409, "{field}");
    }
    assert!(load(home).revision.get() == before);
    let confirm = |network: &Value, state: &str, key: &Value, seen: &str| {
        review_enabled(home, "device-a", "approve", &json!({
            "network_id":network,"expected_state":state,"fingerprint_sha256":key,"expected_last_seen_at":seen
        })).0
    };
    let id = &network["network_id"];
    let key = &original["fingerprint_sha256"];
    let first = &load(home).agents[0].last_seen_at;
    assert_eq!(confirm(&json!("other"), "pending_pairing", key, first), 409);
    assert_eq!(
        confirm(id, "pending_pairing", &json!("a".repeat(64)), first),
        409
    );
    assert_eq!(confirm(id, "pending_pairing", key, first), 200);
    assert_eq!(review_enabled(home, "device-a", "pause", &json!({})).0, 200);
    let paused = &load(home).agents[0].last_seen_at;
    assert_eq!(confirm(id, "pending_pairing", key, paused), 409);
    assert_eq!(confirm(id, "paused", key, first), 409);
    assert_eq!(load(home).agents[0].state, "paused");
    assert_eq!(confirm(id, "paused", key, paused), 200);
    let revoke = |id| review_enabled(home, id, "revoke", &json!({})).0;
    assert_eq!(revoke("device-a"), 200);
    assert_eq!(confirm(id, "paused", key, paused), 409);
    assert_eq!(register_enabled(home, &original).0, 409);
    assert_eq!(load(home).agents[0].state, "revoked");

    let register = |id| {
        let mut body = original.clone();
        body["agent_id"] = Value::String(id);
        register_enabled(home, &body).0
    };
    for id in [".", ".."] {
        assert_eq!(register(id.into()), 400);
    }
    assert_eq!(register("work/a".into()), 201);
    assert_eq!(register("work%2Fa".into()), 201);
    assert_eq!(revoke("work%FF"), 400);
    assert_eq!(revoke("work%2Fa"), 200);
    let state = load(home);
    assert_eq!(state.agents[1].state, "revoked");
    assert_eq!(state.agents[2].state, "pending_pairing");
    assert_eq!(revoke("work%252Fa"), 200);
    assert_eq!(load(home).agents[2].state, "revoked");
}

#[test]
fn state_is_encrypted_at_rest() {
    let dir = tempdir().unwrap();
    let state = fresh();
    save(dir.path(), &state).unwrap();
    let bytes = std::fs::read(dir.path().join("secrets/agent_network_local_state_v1.enc")).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains(&state.device_secret));
    assert_eq!(load(dir.path()).device_key_id, state.device_key_id);
}

#[test]
fn unreadable_existing_state_requires_recovery_instead_of_reset() {
    let dir = tempdir().unwrap();
    let mut store = crate::encrypted_secret_store::EncryptedFileSecretStore::new(dir.path());
    store
        .set_secret("agent_network/local_state_v1", "not-json")
        .unwrap();
    assert!(load(dir.path()).recovery.required);
}

#[test]
fn capability_discovery_is_hidden_until_the_experimental_toggle_is_enabled() {
    let dir = tempdir().unwrap();
    let (code, response) = super::capability(dir.path());
    assert_eq!(code, 404, "{response}");
    assert_eq!(response["error"], "not_found");
}

#[cfg(feature = "agent_network_mls")]
#[test]
fn owner_group_is_created_and_restored_from_encrypted_network_state() {
    use crate::agent_network_mls::LocalMlsGroup;

    let dir = tempdir().unwrap();
    let (code, response) = create_enabled(dir.path(), &json!({"display_name":"MLS test"}));
    assert_eq!(code, 201, "{response}");
    let state = load(dir.path());
    let network = &state.networks[0];
    let encoded = network
        .mls_snapshot
        .as_deref()
        .expect("owner group snapshot");
    let bytes = Zeroizing::new(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .unwrap(),
    );
    let mut group = LocalMlsGroup::restore_snapshot(state.device_key_id.as_bytes(), &bytes)
        .expect("restore group from saved Cluster state");
    assert!(group.encrypt(b"test message").is_ok());
    assert_eq!(response["network_id"], network.network_id);
    assert_eq!(response["mls_epoch"], group.current_epoch());
    assert!(!response.to_string().contains(encoded));
    let encrypted_file =
        std::fs::read_to_string(dir.path().join("secrets/agent_network_local_state_v1.enc"))
            .unwrap();
    assert!(!encrypted_file.contains(encoded));
}

#[test]
fn legacy_encrypted_state_restarts_with_empty_replay_indexes() {
    let dir = tempdir().unwrap();
    let legacy = json!({
        "schema_version": SCHEMA,
        "device_key_id": "device-legacy",
        "device_secret": "secret",
        "networks": [],
        "pending": [],
        "context_proposals": []
    });
    let mut store = crate::encrypted_secret_store::EncryptedFileSecretStore::new(dir.path());
    store
        .set_secret(SECRET_ID, &legacy.to_string())
        .expect("legacy state write");
    let state = load(dir.path());
    assert!(state.replay.is_empty());
    assert!(state.epochs.is_empty());
    assert_eq!(state.device_key_id, "device-legacy");
}

#[test]
fn context_proposal_transitions_are_restart_safe_and_terminal() {
    let dir = tempdir().unwrap();
    let mut state = fresh();
    let package = AgentNetworkContextPackageV1 {
        schema_version: guard_contracts::AGENT_NETWORK_CONTEXT_PACKAGE_SCHEMA_V1.into(),
        package_id: "pkg-1".into(),
        source_digest: "a".repeat(64),
        revision: 1,
        disclosure_class: "summary".into(),
        expires_at: "2099-01-01T00:00:00Z".into(),
        ciphertext: "opaque".into(),
        provenance_signature: "sig".into(),
    };
    let (status, _, changed) = super::context::record_context(&mut state, package.clone(), None);
    assert_eq!(status, 202);
    assert!(changed);
    save(dir.path(), &state).unwrap();
    transition_context(&mut state, "pkg-1", "admitted", None).unwrap();
    assert_eq!(
        transition_context(&mut state, "pkg-1", "rejected", None)
            .unwrap_err()
            .0,
        409
    );
    save(dir.path(), &state).unwrap();
    let mut restored = load(dir.path());
    let (status, receipt, changed) =
        super::context::record_context(&mut restored, package.clone(), None);
    assert_eq!(status, 202);
    assert_eq!(receipt["state"], "admitted");
    assert!(!changed);
    let mut different = package.clone();
    different.ciphertext = "different".into();
    let (status, response, changed) =
        super::context::record_context(&mut restored, different, None);
    assert_eq!(status, 409);
    assert_eq!(response["error"], "context_package_conflict");
    assert!(!changed);
    restored.context_proposals[0].package.expires_at = "2000-01-01T00:00:00Z".into();
    restored.context_proposals[0].state = "quarantined".into();
    assert_eq!(
        transition_context(&mut restored, "pkg-1", "admitted", None)
            .unwrap_err()
            .0,
        409
    );
    transition_context(&mut restored, "pkg-1", "rejected", None).unwrap();
    let expired = restored.context_proposals[0].package.clone();
    let (_, response, changed) = super::context::record_context(&mut restored, expired, None);
    assert_eq!(response["error"], "context_expired");
    assert!(!changed);
    let fresh_package = AgentNetworkContextPackageV1 {
        package_id: "pkg-2".into(),
        ..package
    };
    assert_eq!(
        super::context::record_context(&mut restored, fresh_package, None).0,
        202
    );
    assert_eq!(restored.context_proposals.len(), 1);
}

#[test]
fn replay_ledger_rejects_stale_epoch_and_conflicting_reuse() {
    let mut state = fresh();
    let created_at = chrono::Utc::now();
    let expires_at = created_at + chrono::Duration::hours(1);
    let envelope =
        |message_id: &str, idempotency_key: &str, epoch: u64| AgentNetworkCiphertextEnvelopeV1 {
            schema_version: AGENT_NETWORK_ENVELOPE_SCHEMA_V1.into(),
            protocol_version: guard_contracts::AGENT_NETWORK_PROTOCOL_VERSION_V1.into(),
            network_id: "network-1".into(),
            conversation_id: None,
            message_id: message_id.into(),
            sender_key_id: "sender".into(),
            recipient_key_id: "recipient".into(),
            epoch,
            nonce: "A".repeat(16),
            ciphertext: "AA==".into(),
            aad_sha256: "a".repeat(64),
            idempotency_key: idempotency_key.into(),
            created_at: created_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            expires_at: expires_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            signature: "A".repeat(16),
        };
    assert_eq!(record_envelope(&mut state, envelope("m1", "k1", 4)).0, 202);
    let home = tempdir().unwrap();
    save(home.path(), &state).unwrap();
    let mut state = load(home.path());
    assert_eq!(record_envelope(&mut state, envelope("m1", "k1", 4)).0, 202);
    let mut changed = envelope("m1", "k1", 4);
    changed.ciphertext = "AQ==".into();
    assert_eq!(record_envelope(&mut state, changed).0, 409);
    assert_eq!(record_envelope(&mut state, envelope("m2", "k1", 4)).0, 409);
    assert_eq!(record_envelope(&mut state, envelope("m2", "k2", 3)).0, 409);
}

#[test]
fn hook_effect_receipt_digest_is_stable_and_content_free() {
    let binding = guard_contracts::AgentNetworkApprovalBindingV1 {
        schema_version: guard_contracts::AGENT_NETWORK_HOOK_SCHEMA_V1.into(),
        network_id: "network-1".into(),
        recipient_key_id: "recipient".into(),
        capability_digest: "a".repeat(64),
        content_class: "encrypted_context".into(),
        policy_generation: 1,
        effect_digest: "b".repeat(64),
    };
    let effect = guard_contracts::AgentNetworkHookEffectV1::Submit(binding);
    assert_eq!(effect_digest(&effect), effect_digest(&effect));
    assert_eq!(effect_digest(&effect).len(), 64);
    assert!(!serde_json::to_string(&effect)
        .unwrap()
        .contains("plaintext"));
}

#[test]
fn invite_signature_round_trips_with_owner_public_key() {
    let state = fresh();
    let public_key = invite_public_key(&state.device_secret).expect("public key");
    let signature = invite_signature(
        &state.device_secret,
        "network-1",
        "Example",
        "invite-1",
        "2099-01-01T00:00:00Z",
    );
    let public_key = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(public_key)
        .unwrap();
    let owner_fingerprint = invite_public_key_fingerprint(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&public_key),
    );
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(signature)
        .unwrap();
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(
            &invite_signing_bytes(
                "network-1",
                "Example",
                "invite-1",
                "2099-01-01T00:00:00Z",
                &owner_fingerprint,
            ),
            &signature,
        )
        .expect("invite signature");
}

#[test]
fn hook_effect_submit_receive_handoff_is_restart_safe_and_terminal() {
    let dir = tempdir().unwrap();
    let mut state = fresh();
    state.hook_effects.push(HookEffectReceipt {
        effect_digest: "a".repeat(64),
        state: "prepared".into(),
        created_at: now(),
    });
    transition_hook_effect(&mut state, &"a".repeat(64), "submitted").unwrap();
    save(dir.path(), &state).unwrap();
    let mut restored = load(dir.path());
    transition_hook_effect(&mut restored, &"a".repeat(64), "received").unwrap();
    assert_eq!(restored.hook_effects[0].state, "received");
    assert_eq!(
        transition_hook_effect(&mut restored, &"a".repeat(64), "submit")
            .unwrap_err()
            .0,
        409
    );
    save(dir.path(), &restored).unwrap();
    assert_eq!(load(dir.path()).hook_effects[0].state, "received");
}

#[test]
fn audit_proof_binds_the_ordered_snapshot_to_the_local_device() {
    let mut state = fresh();
    audit_event(&mut state, "context_send", "opaque", "approved");
    audit_event(&mut state, "context_send", "opaque", "cancelled");
    let proof = super::agents::audit_proof(&state).unwrap();
    let codec = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let pinned = invite_public_key(&state.device_secret).unwrap();
    assert_eq!(proof["public_key"], pinned);
    let key = UnparsedPublicKey::new(&ED25519, codec.decode(pinned).unwrap());
    let sig = codec.decode(proof["signature"].as_str().unwrap()).unwrap();
    let verify = |items: &[AuditRecord]| {
        let mut message = b"hol-cluster-audit/v1\0".to_vec();
        let rows: Vec<_> = items
            .iter()
            .map(|r| json!([r.event_id, r.action, r.target_digest, r.outcome, r.at]))
            .collect();
        serde_json::to_writer(&mut message, &rows).unwrap();
        key.verify(&message, &sig).is_ok()
    };
    assert!(verify(&state.audit));
    assert!(!verify(&state.audit[..1]));
    state.audit.reverse();
    assert!(!verify(&state.audit));
    state.audit.reverse();
    state.audit[0].outcome = "cancelled".into();
    assert!(!verify(&state.audit));
    state
        .audit
        .resize(MAX_AUDIT_RECORDS, state.audit[0].clone());
    for _ in 0..2 {
        audit_event(&mut state, "context_send", "opaque", "approved");
    }
    assert_eq!(state.audit.len(), MAX_AUDIT_RECORDS);
    assert_ne!(
        state.audit[MAX_AUDIT_RECORDS - 2].event_id,
        state.audit[MAX_AUDIT_RECORDS - 1].event_id
    );
}

#[test]
fn registration_audit_is_digest_only_and_recovery_is_bounded() {
    let mut state = fresh();
    audit_event(
        &mut state,
        "runtime_registered",
        "agent-1",
        "pending_pairing",
    );
    assert_eq!(state.audit.len(), 1);
    assert_eq!(state.audit[0].target_digest.len(), 64);
    assert!(!serde_json::to_string(&state.audit)
        .unwrap()
        .contains("agent-1"));
    state.recovery.required = true;
    state.recovery.reason_code = Some("membership_fork".into());
    let encoded = serde_json::to_string(&state).unwrap();
    let restored: State = serde_json::from_str(&encoded).unwrap();
    assert!(restored.recovery.required);
    assert_eq!(
        restored.recovery.reason_code.as_deref(),
        Some("membership_fork")
    );
}
