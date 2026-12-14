//! Persist a human-approved ciphertext effect before a hook may submit it.
use super::*;
use crate::agent_network_local::context::context_envelope_signing_bytes;
use crate::agent_network_local::core::{load, save};
use crate::agent_network_local::mls_lifecycle::{encode, restore_group};
use guard_contracts::AgentNetworkApprovalBindingV1;

pub(in crate::agent_network_local) const MAX_CONTEXT_DISPATCHES: usize = 256;
const RECEIPT_RECONCILIATION_GRACE: chrono::TimeDelta = chrono::TimeDelta::minutes(5);

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Approved,
    Submitting,
    Retrying,
    Accepted,
    Acknowledged,
    PeerVerified,
    Expired,
    Stale,
}

enum PhaseObservation {
    Relay(Phase),
    Acknowledgment(Option<String>),
    MissingAfterExpiry,
    ExpiredBeforeFirstTransport,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContextDispatch {
    workspace_id: String,
    runtime_id: String,
    recipient_uaid: String,
    binding: AgentNetworkApprovalBindingV1,
    envelope: AgentNetworkCiphertextEnvelopeV1,
    phase: Phase,
}

fn dispatch_status(entry: &ContextDispatch) -> Value {
    let phase = if entry.phase == Phase::Retrying {
        Phase::Submitting
    } else {
        entry.phase
    };
    json!({"message_id":entry.envelope.message_id,"state":phase})
}

fn retain_for_receipt(entry: &ContextDispatch, now: chrono::DateTime<chrono::Utc>) -> bool {
    let cutoff = if matches!(
        entry.phase,
        Phase::Submitting | Phase::Retrying | Phase::Accepted
    ) {
        now - RECEIPT_RECONCILIATION_GRACE
    } else {
        now
    };
    chrono::DateTime::parse_from_rfc3339(&entry.envelope.expires_at)
        .is_ok_and(|until| until > cutoff)
}

pub(in crate::agent_network_local) fn pending_sends(state: &State, network_id: &str) -> Vec<Value> {
    let now = chrono::Utc::now();
    state
        .context_dispatches
        .iter()
        .rev()
        .filter(|entry| {
            entry.binding.network_id == network_id
                && matches!(
                    entry.phase,
                    Phase::Approved | Phase::Submitting | Phase::Retrying | Phase::Accepted
                )
                && retain_for_receipt(entry, now)
        })
        .map(|entry| {
            let state = if entry.phase == Phase::Accepted {
                "accepted"
            } else {
                "approved"
            };
            json!({"message_id":entry.envelope.message_id,"state":state,
                "recipient_uaid":entry.recipient_uaid,"binding":entry.binding})
        })
        .collect()
}

fn current_routing<'a>(
    state: &'a State,
    envelope: &AgentNetworkCiphertextEnvelopeV1,
) -> Option<(&'a str, &'a str)> {
    state
        .networks
        .iter()
        .find(|network| network.network_id == envelope.network_id)?
        .membership_routing
        .as_ref()?
        .context_address(&envelope.recipient_key_id)
}

pub(crate) fn approve_context_envelope(
    home: &Path,
    workspace_id: &str,
    policy_generation: u64,
    envelope: AgentNetworkCiphertextEnvelopeV1,
) -> Result<Value, &'static str> {
    gate(home).map_err(|_| "network_disabled")?;
    approve_context_envelope_enabled(home, workspace_id, policy_generation, envelope)
}

fn approve_context_envelope_enabled(
    home: &Path,
    workspace_id: &str,
    policy_generation: u64,
    envelope: AgentNetworkCiphertextEnvelopeV1,
) -> Result<Value, &'static str> {
    if envelope.validate().is_err()
        || !is_uuid(&envelope.message_id)
        || envelope.conversation_id.as_deref()
            != Some(agent_network_transport::CONTEXT_CONVERSATION_ID)
        || !guard_contracts::envelope_lifetime_valid(&envelope, std::time::SystemTime::now())
    {
        return Err("network_context_envelope_invalid");
    }
    let _lock = NETWORK_STATE_LOCK
        .lock()
        .map_err(|_| "network_state_unavailable")?;
    let mut state = load(home);
    let group =
        restore_group(&state, &envelope.network_id).map_err(|_| "network_group_unavailable")?;
    if envelope.sender_key_id != state.device_key_id
        || envelope.epoch != group.current_epoch()
        || !group.contains_peer(envelope.recipient_key_id.as_bytes())
        || group
            .sign_context_envelope(&context_envelope_signing_bytes(&envelope))
            .ok()
            .is_none_or(|signature| encode(&signature) != envelope.signature)
    {
        return Err("network_context_envelope_unverified");
    }
    let (runtime_id, recipient_uaid) =
        current_routing(&state, &envelope).ok_or("network_context_recipient_route_unavailable")?;
    let grant = load_grant(home, &json!({"runtime_id":runtime_id}))
        .map_err(|_| "network_context_grant_unavailable")?;
    let mut effect = Sha256::new();
    effect.update(b"hol-network-context-dispatch/v1\0");
    effect.update(workspace_id.as_bytes());
    effect.update([0]);
    effect.update(serde_json::to_vec(&envelope).map_err(|_| "network_context_envelope_invalid")?);
    let binding = AgentNetworkApprovalBindingV1 {
        schema_version: guard_contracts::AGENT_NETWORK_HOOK_SCHEMA_V1.into(),
        network_id: envelope.network_id.clone(),
        recipient_key_id: envelope.recipient_key_id.clone(),
        capability_digest: hex::encode(Sha256::digest(grant.grant_id.as_bytes())),
        content_class: "encrypted_context".into(),
        policy_generation,
        effect_digest: hex::encode(effect.finalize()),
    };
    if let Some(existing) = state
        .context_dispatches
        .iter()
        .find(|entry| entry.envelope.message_id == envelope.message_id)
    {
        if existing.workspace_id != workspace_id
            || existing.binding != binding
            || existing.runtime_id != runtime_id
            || existing.recipient_uaid != recipient_uaid
        {
            return Err("network_context_approval_conflict");
        }
        return Ok(json!({"binding":binding,"status":dispatch_status(existing)}));
    }
    let entry = ContextDispatch {
        workspace_id: workspace_id.into(),
        runtime_id: runtime_id.into(),
        recipient_uaid: recipient_uaid.into(),
        binding,
        envelope,
        phase: Phase::Approved,
    };
    let now = chrono::Utc::now();
    state
        .context_dispatches
        .retain(|entry| retain_for_receipt(entry, now));
    if state.context_dispatches.len() >= MAX_CONTEXT_DISPATCHES {
        return Err("network_context_dispatch_quota");
    }
    let response = json!({"binding":entry.binding,"status":dispatch_status(&entry)});
    state.context_dispatches.push(entry);
    save(home, &state)?;
    Ok(response)
}

pub(crate) fn dispatch_context(
    home: &Path,
    policy_generation: impl FnOnce() -> Result<u64, &'static str>,
    binding: &AgentNetworkApprovalBindingV1,
) -> Result<Value, &'static str> {
    gate(home).map_err(|_| "network_disabled")?;
    dispatch_context_enabled(
        home,
        policy_generation,
        binding,
        |grant, entry| {
            super::membership_outbox::retained_ciphertext_receipt(home, grant, &entry.envelope)
                .map_err(|_| "network_context_delivery_pending")
        },
        |grant, entry| {
            super::membership_outbox::send_retained_ciphertext(
                home,
                grant,
                &entry.recipient_uaid,
                &entry.envelope,
            )
            .map_err(|_| "network_context_delivery_pending")
        },
    )
}

fn dispatch_context_enabled(
    home: &Path,
    policy_generation: impl FnOnce() -> Result<u64, &'static str>,
    binding: &AgentNetworkApprovalBindingV1,
    receipt: impl FnOnce(
        &PairedGrant,
        &ContextDispatch,
    ) -> Result<Option<super::membership_outbox::DeliveryReceipt>, &'static str>,
    submit: impl FnOnce(&PairedGrant, &ContextDispatch) -> Result<Option<String>, &'static str>,
) -> Result<Value, &'static str> {
    let lock = NETWORK_STATE_LOCK
        .lock()
        .map_err(|_| "network_state_unavailable")?;
    let state = load(home);
    let entry = state
        .context_dispatches
        .iter()
        .find(|entry| &entry.binding == binding)
        .ok_or("network_context_approval_required")?;
    if matches!(
        entry.phase,
        Phase::PeerVerified | Phase::Acknowledged | Phase::Expired
    ) {
        return Ok(dispatch_status(entry));
    }
    drop(lock);
    // A receipt lookup cannot spend an approval. Check it first so retries
    // after policy or membership changes can still observe prior delivery.
    let grant = load_grant(home, &json!({"runtime_id":entry.runtime_id}))
        .map_err(|_| "network_context_grant_unavailable")?;
    if let Some(receipt) = receipt(&grant, entry)? {
        let observation = if receipt.state == "acknowledged" {
            PhaseObservation::Acknowledgment(receipt.peer_signature)
        } else {
            PhaseObservation::Relay(relay_phase(&receipt.state))
        };
        return save_phase(home, binding, observation);
    }
    if !not_expired(&entry.envelope.expires_at) {
        return save_phase(home, binding, PhaseObservation::MissingAfterExpiry);
    }
    if entry.phase == Phase::Stale {
        return Err("network_context_approval_stale");
    }

    let generation = policy_generation()?;
    let lock = NETWORK_STATE_LOCK
        .lock()
        .map_err(|_| "network_state_unavailable")?;
    let mut state = load(home);
    let index = state
        .context_dispatches
        .iter()
        .position(|entry| &entry.binding == binding)
        .ok_or("network_context_approval_required")?;
    let entry = &state.context_dispatches[index];
    match entry.phase {
        Phase::PeerVerified | Phase::Acknowledged | Phase::Expired => {
            return Ok(dispatch_status(entry))
        }
        Phase::Accepted => return Err("network_context_delivery_pending"),
        Phase::Stale => return Err("network_context_approval_stale"),
        Phase::Approved | Phase::Submitting | Phase::Retrying => {}
    }
    if let Err(code) = check_send_approval(&state, entry, generation, &grant) {
        if matches!(
            code,
            "network_context_approval_stale" | "network_context_grant_changed"
        ) {
            if matches!(entry.phase, Phase::Submitting | Phase::Retrying) {
                return Err("network_context_delivery_pending");
            }
            state.context_dispatches[index].phase = Phase::Stale;
            save(home, &state)?;
        }
        return Err(code);
    }
    // Persist the attempt before transport. A missing receipt cannot prove an
    // earlier request failed while the relay may still be accepting it.
    // Once a second attempt starts, neither attempt can prove the other stayed local.
    let first_attempt = entry.phase == Phase::Approved;
    state.context_dispatches[index].phase = if first_attempt {
        Phase::Submitting
    } else {
        Phase::Retrying
    };
    save(home, &state)?;
    drop(lock);
    let observation = match submit(&grant, &state.context_dispatches[index])? {
        Some(status) => PhaseObservation::Relay(relay_phase(&status)),
        None if first_attempt => PhaseObservation::ExpiredBeforeFirstTransport,
        None => PhaseObservation::MissingAfterExpiry,
    };
    save_phase(home, binding, observation)
}

fn check_send_approval(
    state: &State,
    entry: &ContextDispatch,
    generation: u64,
    grant: &PairedGrant,
) -> Result<(), &'static str> {
    if generation != entry.binding.policy_generation
        || current_routing(state, &entry.envelope)
            != Some((entry.runtime_id.as_str(), entry.recipient_uaid.as_str()))
    {
        return Err("network_context_approval_stale");
    }
    let group = restore_group(state, &entry.envelope.network_id)
        .map_err(|_| "network_group_unavailable")?;
    if group.require_active().is_err()
        || group.current_epoch() != entry.envelope.epoch
        || !group.contains_peer(entry.envelope.recipient_key_id.as_bytes())
    {
        return Err("network_context_approval_stale");
    }
    if entry.binding.capability_digest != hex::encode(Sha256::digest(grant.grant_id.as_bytes())) {
        return Err("network_context_grant_changed");
    }
    Ok(())
}

fn relay_phase(status: &str) -> Phase {
    match status {
        "acknowledged" => Phase::Acknowledged,
        "expired" => Phase::Expired,
        _ => Phase::Accepted,
    }
}

fn save_phase(
    home: &Path,
    binding: &AgentNetworkApprovalBindingV1,
    observation: PhaseObservation,
) -> Result<Value, &'static str> {
    let _lock = NETWORK_STATE_LOCK
        .lock()
        .map_err(|_| "network_state_unavailable")?;
    let mut latest = load(home);
    let index = latest
        .context_dispatches
        .iter()
        .position(|entry| &entry.binding == binding)
        .ok_or("network_context_approval_required")?;
    let entry = &latest.context_dispatches[index];
    let phase = match observation {
        PhaseObservation::Acknowledgment(Some(proof))
            if super::super::context::verifies_delivery(&latest, &entry.envelope, &proof) =>
        {
            Phase::PeerVerified
        }
        PhaseObservation::Acknowledgment(_) => Phase::Acknowledged,
        PhaseObservation::Relay(phase) => phase,
        PhaseObservation::ExpiredBeforeFirstTransport if entry.phase == Phase::Submitting => {
            Phase::Expired
        }
        PhaseObservation::MissingAfterExpiry | PhaseObservation::ExpiredBeforeFirstTransport => {
            match entry.phase {
                Phase::Approved | Phase::Stale => Phase::Expired,
                Phase::Submitting | Phase::Retrying => {
                    return Err("network_context_delivery_pending")
                }
                Phase::Accepted | Phase::PeerVerified | Phase::Acknowledged | Phase::Expired => {
                    return Ok(dispatch_status(entry));
                }
            }
        }
    };
    let entry = &mut latest.context_dispatches[index];
    if entry.phase != Phase::PeerVerified
        && (matches!(phase, Phase::PeerVerified | Phase::Acknowledged)
            || !matches!(entry.phase, Phase::Acknowledged | Phase::Expired))
    {
        entry.phase = phase;
    }
    let response = dispatch_status(entry);
    save(home, &latest)?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_network_local::context::prepare_context_envelope;
    use crate::agent_network_local::core::create_enabled;
    use crate::agent_network_mls::LocalMlsMember;

    #[test]
    fn context_hooks_spend_only_the_exact_current_policy_approval() {
        let home = tempfile::tempdir().unwrap();
        let (_, created) = create_enabled(home.path(), &json!({"display_name":"Relay"}));
        let network = created["network_id"].as_str().unwrap();
        let mut state = load(home.path());
        let mut group = restore_group(&state, network).unwrap();
        let peer = LocalMlsMember::new(b"relay-peer").unwrap();
        group
            .add_member(peer.key_package().unwrap().key_package())
            .unwrap();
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
        let approved =
            approve_context_envelope_enabled(home.path(), "workspace-1", 4, envelope.clone())
                .unwrap();
        let binding: AgentNetworkApprovalBindingV1 =
            serde_json::from_value(approved["binding"].clone()).unwrap();
        let restored = load(home.path());
        assert!(pending_sends(&restored, "another-network").is_empty());
        assert_eq!(
            pending_sends(&restored, network),
            vec![json!({"message_id":envelope.message_id,"state":"approved",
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
        let stale = approve_context_envelope_enabled(home.path(), "workspace-1", 4, stale_envelope)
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
        let uncertain =
            approve_context_envelope_enabled(home.path(), "workspace-1", 4, uncertain_envelope)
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
        let next =
            approve_context_envelope_enabled(home.path(), "workspace-1", 4, next_envelope).unwrap();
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
            dispatch_context_enabled(home.path(), no_policy, &binding, no_receipt, no_send)
                .unwrap(),
            acknowledged
        );
    }
}
