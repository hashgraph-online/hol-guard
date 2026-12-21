use super::*;
use crate::agent_network_local::context::prepare_context_envelope;
use crate::agent_network_local::core::create_enabled;
use crate::agent_network_mls::LocalMlsMember;

struct Fixture {
    home: tempfile::TempDir,
    binding: AgentNetworkApprovalBindingV1,
    envelope: AgentNetworkCiphertextEnvelopeV1,
    group: crate::agent_network_mls::LocalMlsGroup,
    receiver: crate::agent_network_mls::LocalMlsGroup,
    ciphertext: Vec<u8>,
}

fn setup() -> Fixture {
    let home = tempfile::tempdir().unwrap();
    let (_, created) = create_enabled(home.path(), &json!({"display_name":"Relay"}));
    let network = created["network_id"].as_str().unwrap();
    let mut state = load(home.path());
    let mut group = restore_group(&state, network).unwrap();
    let peer = LocalMlsMember::new(b"relay-peer").unwrap();
    let welcome = group
        .add_member(peer.key_package().unwrap().key_package())
        .unwrap();
    let receiver =
        crate::agent_network_mls::join_group(peer, &welcome, group.export_ratchet_tree()).unwrap();
    state.networks[0].mls_snapshot = Some(encode(&group.snapshot().unwrap()));
    let runtime_id = "368d96d2-ae26-44f9-a97d-18948313609d";
    state.networks[0].membership_routing = Some(
        serde_json::from_value(json!({
            "runtime_id":runtime_id,
            "recipients":[{"recipient_key_id":"relay-peer","recipient_uaid":"uaid:aid:peer"}],
        }))
        .unwrap(),
    );
    save(home.path(), &state).unwrap();
    super::super::store_grant(
        &mut EncryptedFileSecretStore::new(home.path()),
        &PairedGrant {
            grant_id: "31b9e8e1-f40d-465e-be33-503820b987c1".into(),
            runtime_id: runtime_id.into(),
            token: format!("hol_agt_{}", "A".repeat(43)),
            scopes: vec!["network:relay".into()],
            expires_at: "2099-01-01T00:00:00Z".into(),
            relay_uaid: None,
        },
    )
    .unwrap();
    let ciphertext = group.encrypt(b"opaque-data").unwrap();
    let envelope = prepare_context_envelope(
        network,
        &state.device_key_id,
        "relay-peer".into(),
        &group,
        &ciphertext,
        None,
    )
    .unwrap();
    let approved = approve_context_envelope_enabled(
        home.path(),
        "workspace-1",
        4,
        "uaid:aid:peer",
        envelope.clone(),
    )
    .unwrap();
    let binding: AgentNetworkApprovalBindingV1 =
        serde_json::from_value(approved["binding"].clone()).unwrap();
    Fixture {
        home,
        binding,
        envelope,
        group,
        receiver,
        ciphertext,
    }
}

mod approval;

#[test]
fn a_retained_self_route_cannot_start_or_reset_a_send() {
    for phase in [Phase::Approved, Phase::Submitting, Phase::Retrying] {
        let Fixture { home, binding, .. } = setup();
        let home = home.path();
        let mut state = load(home);
        let entry = &mut state.context_dispatches[0];
        entry.phase = phase;
        let mut grant = load_grant(home, &json!({"runtime_id":entry.runtime_id})).unwrap();
        grant.relay_uaid = Some(entry.recipient_uaid.clone());
        store_grant(&mut EncryptedFileSecretStore::new(home), &grant).unwrap();
        save(home, &state).unwrap();
        let result = dispatch_context_enabled(
            home,
            || Ok(4),
            &binding,
            |_, _| Ok(None),
            |_, _| panic!("a local refusal must precede transport"),
        );
        let retained = load(home).context_dispatches[0].phase;
        if phase == Phase::Approved {
            assert_eq!(result, Err("network_context_approval_stale"));
            assert!(retained == Phase::Stale);
        } else {
            assert_eq!(result, Err("network_context_delivery_pending"));
            assert!(retained == phase);
        }
    }
}

#[test]
fn cancellation_and_first_submission_are_mutually_exclusive() {
    let Fixture {
        home,
        binding,
        envelope,
        ..
    } = setup();
    let home = home.path();
    let digest = &binding.effect_digest;
    assert!(cancel_unsent(home, "wrong").is_err());
    let result = dispatch_context_enabled(
        home,
        || Ok(4),
        &binding,
        |_, _| {
            cancel_unsent(home, digest).unwrap();
            Ok(None)
        },
        |_, _| panic!("cancellation must win before the first submission"),
    );
    assert_eq!(result, Err("network_context_approval_stale"));
    assert!(pending_sends(&load(home), &binding.network_id).is_empty());
    let replay =
        approve_context_envelope_enabled(home, "workspace-1", 4, "uaid:aid:peer", envelope)
            .unwrap();
    assert_eq!(replay["status"]["state"], "stale");
    let events = &load(home).audit;
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].outcome, "approved");
    assert_eq!(events[1].outcome, "cancelled");
    assert_eq!(events[0].target_digest, events[1].target_digest);
    assert_eq!(
        dispatch_context_enabled(
            home,
            || panic!(),
            &binding,
            |_, _| Ok(None),
            |_, _| panic!()
        ),
        Err("network_context_approval_stale")
    );

    let second = setup();
    let home = second.home.path();
    let binding = second.binding;
    let result = dispatch_context_enabled(
        home,
        || Ok(4),
        &binding,
        |_, _| Ok(None),
        |_, _| {
            assert!(cancel_unsent(home, &binding.effect_digest).is_err());
            assert_eq!(
                pending_sends(&load(home), &binding.network_id)[0]["can_cancel"],
                false
            );
            Ok(Some("accepted".into()))
        },
    )
    .unwrap();
    assert_eq!(result["state"], "accepted");
    assert!(cancel_unsent(home, &binding.effect_digest).is_err());
}

#[test]
fn dispatch_only_promotes_a_receipt_signed_for_the_original_envelope() {
    for valid in [true, false] {
        let Fixture {
            home,
            binding,
            envelope,
            receiver,
            ..
        } = setup();
        let mut bytes = b"hol-agent-network/context-receipt/v1\0".to_vec();
        bytes.extend(Sha256::digest(serde_json::to_vec(&envelope).unwrap()));
        let mut proof = receiver.sign_context_envelope(&bytes).unwrap();
        if !valid {
            proof[0] ^= 1;
        }
        let raw = serde_json::to_vec(&json!({
            "messageId": envelope.message_id, "state": "acknowledged",
            "ciphertext": true, "peerSignature": encode(&proof),
        }))
        .unwrap();
        let result = dispatch_context_enabled(
            home.path(),
            || panic!("unexpected policy check"),
            &binding,
            |_, entry| {
                Ok(Some(
                    super::super::membership_outbox::read_receipt(&raw, &entry.envelope.message_id)
                        .unwrap(),
                ))
            },
            |_, _| panic!("unexpected send"),
        )
        .unwrap();
        assert_eq!(
            result["state"],
            if valid {
                "peer_verified"
            } else {
                "acknowledged"
            }
        );
        assert!(pending_sends(&load(home.path()), &envelope.network_id).is_empty());
        let replay = dispatch_context_enabled(
            home.path(),
            || panic!(),
            &binding,
            |_, _| panic!(),
            |_, _| panic!(),
        )
        .unwrap();
        assert_eq!(replay, result);
    }
}

#[test]
fn limited_send_recovers_a_lost_response_without_spending_another_approval() {
    let Fixture {
        home,
        binding,
        envelope,
        ..
    } = setup();
    for status in [429, 503] {
        let result = dispatch_context_enabled(
            home.path(),
            || Ok(4),
            &binding,
            |_, _| Ok(None),
            |_, entry| {
                assert_eq!(entry.envelope, envelope);
                Err(delivery_error((status, json!({"message":"private"}))))
            },
        );
        assert_eq!(
            result,
            Err(if status == 429 {
                "network_context_rate_limited"
            } else {
                "network_context_delivery_pending"
            })
        );
        let pending = pending_sends(&load(home.path()), &envelope.network_id);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0]["can_cancel"], false);
    }
    let receipt = json!({"ciphertext":true,"messageId":envelope.message_id,"state":"accepted"});
    let result = dispatch_context_enabled(
        home.path(),
        || panic!("checking a receipt does not spend an approval"),
        &binding,
        |_, _| {
            Ok(Some(
                super::super::membership_outbox::read_receipt(
                    receipt.to_string().as_bytes(),
                    &envelope.message_id,
                )
                .unwrap(),
            ))
        },
        |_, _| panic!("already accepted"),
    )
    .unwrap();
    assert_eq!(result["state"], "accepted");
}

#[test]
fn context_hooks_spend_only_the_exact_current_policy_approval() {
    let Fixture {
        home,
        binding,
        envelope,
        group,
        ciphertext,
        ..
    } = setup();
    let state = load(home.path());
    let network = envelope.network_id.as_str();
    let restored = load(home.path());
    assert!(pending_sends(&restored, "another-network").is_empty());
    assert_eq!(
        pending_sends(&restored, network),
        vec![json!({"message_id":envelope.message_id,"state":"approved",
            "expires_at":envelope.expires_at,"can_cancel":true,
            "recipient_uaid":"uaid:aid:peer","binding":binding})]
    );
    let no_send = |_: &PairedGrant, _: &ContextDispatch| panic!("approval should not be used");
    let no_receipt = |_: &PairedGrant, _: &ContextDispatch| Ok(None);
    // Only local signature verification can promote the relay's state.
    assert!(super::super::membership_outbox::read_receipt(
        br#"{"messageId":"id","ciphertext":true,"state":"peer_verified"}"#,
        "id",
    )
    .is_err());
    let acknowledged = || {
        super::super::membership_outbox::read_receipt(
            br#"{"messageId":"id","ciphertext":true,"state":"acknowledged"}"#,
            "id",
        )
        .unwrap()
    };
    let no_policy = || panic!("receipt lookup must not check the dispatch policy");
    let mut changed = binding.clone();
    changed.effect_digest = "a".repeat(64);
    assert_eq!(
        dispatch_context_enabled(home.path(), no_policy, &changed, no_receipt, no_send),
        Err("network_context_approval_required")
    );
    let accepted = dispatch_context_enabled(
        home.path(),
        || Ok(4),
        &binding,
        no_receipt,
        |_, entry| {
            assert_eq!(entry.envelope, envelope);
            Ok(Some("accepted".into()))
        },
    )
    .unwrap();
    assert_eq!(accepted["state"], "accepted");
    assert_eq!(
        pending_sends(&load(home.path()), network)[0]["state"],
        "accepted"
    );

    let stale_envelope = prepare_context_envelope(
        network,
        &state.device_key_id,
        "relay-peer".into(),
        &group,
        &ciphertext,
        None,
    )
    .unwrap();
    let stale = approve_context_envelope_enabled(
        home.path(),
        "workspace-1",
        4,
        "uaid:aid:peer",
        stale_envelope,
    )
    .unwrap();
    let stale_binding = serde_json::from_value(stale["binding"].clone()).unwrap();
    assert_eq!(
        dispatch_context_enabled(home.path(), || Ok(5), &stale_binding, no_receipt, no_send),
        Err("network_context_approval_stale")
    );
    assert_eq!(pending_sends(&load(home.path()), network).len(), 1);

    let uncertain_envelope = prepare_context_envelope(
        network,
        &state.device_key_id,
        "relay-peer".into(),
        &group,
        &ciphertext,
        None,
    )
    .unwrap();
    let uncertain = approve_context_envelope_enabled(
        home.path(),
        "workspace-1",
        4,
        "uaid:aid:peer",
        uncertain_envelope,
    )
    .unwrap();
    let uncertain_binding = serde_json::from_value(uncertain["binding"].clone()).unwrap();
    assert_eq!(
        dispatch_context_enabled(
            home.path(),
            || Ok(4),
            &uncertain_binding,
            no_receipt,
            |_, _| {
                assert_eq!(pending_sends(&load(home.path()), network).len(), 2);
                assert_eq!(
                    dispatch_context_enabled(
                        home.path(),
                        || Ok(4),
                        &uncertain_binding,
                        no_receipt,
                        |_, _| Err("network_context_delivery_pending"),
                    ),
                    Err("network_context_delivery_pending")
                );
                Ok(None)
            }
        ),
        Err("network_context_delivery_pending")
    );
    assert_eq!(
        dispatch_context_enabled(
            home.path(),
            || Ok(5),
            &uncertain_binding,
            no_receipt,
            no_send
        ),
        Err("network_context_delivery_pending")
    );
    assert_eq!(pending_sends(&load(home.path()), network).len(), 2);

    let mut latest = load(home.path());
    let inflight = latest
        .context_dispatches
        .iter_mut()
        .find(|entry| entry.binding == uncertain_binding)
        .unwrap();
    let now = chrono::Utc::now();
    inflight.envelope.expires_at = (now - chrono::TimeDelta::seconds(1)).to_rfc3339();
    assert!(!retain_for_receipt(
        inflight,
        now + RECEIPT_RECONCILIATION_GRACE
    ));
    save(home.path(), &latest).unwrap();
    let next_envelope = prepare_context_envelope(
        network,
        &state.device_key_id,
        "relay-peer".into(),
        &group,
        &ciphertext,
        None,
    )
    .unwrap();
    let next = approve_context_envelope_enabled(
        home.path(),
        "workspace-1",
        4,
        "uaid:aid:peer",
        next_envelope,
    )
    .unwrap();
    let next_binding = serde_json::from_value(next["binding"].clone()).unwrap();
    assert_eq!(pending_sends(&load(home.path()), network).len(), 3);
    assert_eq!(
        dispatch_context_enabled(
            home.path(),
            no_policy,
            &uncertain_binding,
            no_receipt,
            no_send
        ),
        Err("network_context_delivery_pending")
    );
    let raced = dispatch_context_enabled(
        home.path(),
        no_policy,
        &uncertain_binding,
        |_, _| {
            save_phase(
                home.path(),
                &uncertain_binding,
                PhaseObservation::Relay(Phase::Accepted),
            )?;
            Ok(None)
        },
        no_send,
    )
    .unwrap();
    assert_eq!(raced["state"], "accepted");
    let expired = dispatch_context_enabled(
        home.path(),
        || Ok(4),
        &next_binding,
        no_receipt,
        |_, _| Ok(None),
    )
    .unwrap();
    assert_eq!(expired["state"], "expired");
    assert_eq!(
        dispatch_context_enabled(home.path(), no_policy, &next_binding, no_receipt, no_send)
            .unwrap(),
        expired
    );
    let reconciled = dispatch_context_enabled(
        home.path(),
        no_policy,
        &uncertain_binding,
        |_, _| Ok(Some(acknowledged())),
        no_send,
    )
    .unwrap();
    assert_eq!(reconciled["state"], "acknowledged");

    let mut latest = load(home.path());
    let stale = latest
        .context_dispatches
        .iter_mut()
        .find(|entry| entry.binding == stale_binding)
        .unwrap();
    stale.envelope.expires_at = "2000-01-01T00:00:00Z".into();
    save(home.path(), &latest).unwrap();
    assert_eq!(
        dispatch_context_enabled(
            home.path(),
            no_policy,
            &stale_binding,
            |_, _| Err("network_context_delivery_pending"),
            no_send
        ),
        Err("network_context_delivery_pending")
    );
    let recovered = dispatch_context_enabled(
        home.path(),
        no_policy,
        &stale_binding,
        |_, _| Ok(Some(acknowledged())),
        no_send,
    )
    .unwrap();
    assert_eq!(recovered["state"], "acknowledged");

    latest = load(home.path());
    latest.networks[0].membership_routing = None;
    save(home.path(), &latest).unwrap();
    let acknowledged = dispatch_context_enabled(
        home.path(),
        no_policy,
        &binding,
        |_, entry| {
            assert_eq!(entry.envelope, envelope);
            Ok(Some(acknowledged()))
        },
        no_send,
    )
    .unwrap();
    assert_eq!(acknowledged["state"], "acknowledged");
    assert!(pending_sends(&load(home.path()), network).is_empty());
    assert_eq!(
        dispatch_context_enabled(home.path(), no_policy, &binding, no_receipt, no_send).unwrap(),
        acknowledged
    );
}
