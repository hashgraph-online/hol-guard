use super::*;
use tempfile::tempdir;

#[test]
fn capability_discovery_hides_disabled_or_ineligible_networks() {
    let dir = tempdir().unwrap();

    assert_eq!(capability(dir.path()), (404, json!({"error":"not_found"})));
    assert!(!dir.path().join("secrets").exists());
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
    state.context_proposals.push(ContextProposal {
        package: AgentNetworkContextPackageV1 {
            schema_version: guard_contracts::AGENT_NETWORK_CONTEXT_PACKAGE_SCHEMA_V1.into(),
            package_id: "pkg-1".into(),
            source_digest: "a".repeat(64),
            revision: 1,
            disclosure_class: "summary".into(),
            expires_at: "2099-01-01T00:00:00Z".into(),
            ciphertext: "opaque".into(),
            provenance_signature: "sig".into(),
        },
        state: "quarantined".into(),
    });
    save(dir.path(), &state).unwrap();
    transition_context(&mut state, "pkg-1", "admitted").unwrap();
    assert_eq!(
        transition_context(&mut state, "pkg-1", "rejected")
            .unwrap_err()
            .0,
        409
    );
    save(dir.path(), &state).unwrap();
    assert_eq!(load(dir.path()).context_proposals[0].state, "admitted");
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
    assert_eq!(record_envelope(&mut state, envelope("m1", "k1", 4)).0, 202);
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
fn join_accepts_the_signature_encoding_issued_by_guard() {
    let dir = tempdir().unwrap();
    let owner = fresh();
    let public_key = invite_public_key(&owner.device_secret).unwrap();
    let fingerprint = invite_public_key_fingerprint(&public_key);
    let expiry = (chrono::Utc::now() + chrono::Duration::minutes(2)).to_rfc3339();
    let signature = invite_signature(
        &owner.device_secret,
        "network-1",
        "Example",
        "invite-1",
        &expiry,
    );
    let invite = json!({
        "network_id": "network-1",
        "display_name": "Example",
        "invite_id": "invite-1",
        "expires_at": expiry,
        "owner_public_key": public_key,
        "owner_fingerprint_sha256": fingerprint,
        "confirmed_owner_fingerprint_sha256": fingerprint,
        "signature": signature,
    });

    let (code, response) = join_enabled(dir.path(), &invite);
    assert_eq!(code, 201, "{response}");
    assert_eq!(join_enabled(dir.path(), &invite).0, 202);
    assert_eq!(load(dir.path()).networks.len(), 1);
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
