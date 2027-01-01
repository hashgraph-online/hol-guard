use super::*;

pub(super) fn received(
    runtime_id: &str,
    envelope: &AgentNetworkCiphertextEnvelopeV1,
) -> ContextRelayReceipt {
    ContextRelayReceipt {
        runtime_id: runtime_id.to_owned(),
        same_owner_sender: None,
        message_id: envelope.message_id.clone(),
        received_epoch: Some(envelope.epoch),
        expires_at: envelope.expires_at.clone(),
        last_attempt_sequence: 0,
        displayed: false,
    }
}

// Bind the complete signed envelope, including both endpoint IDs, epoch and ciphertext.
fn receipt_bytes(envelope: &AgentNetworkCiphertextEnvelopeV1) -> Option<Vec<u8>> {
    let mut bytes = b"hol-agent-network/context-receipt/v1\0".to_vec();
    bytes.extend(Sha256::digest(serde_json::to_vec(envelope).ok()?));
    Some(bytes)
}

// Only called after durable quarantine or a byte-identical, previously verified replay.
pub(super) fn sign_delivery(
    home: &Path,
    envelope: &AgentNetworkCiphertextEnvelopeV1,
) -> Option<String> {
    let _lock = NETWORK_STATE_LOCK.lock().ok()?;
    let state = load_current_context(home).ok()?;
    let group = restore_group(&state, &envelope.network_id).ok()?;
    if state.device_key_id != envelope.recipient_key_id
        || group.current_epoch() != envelope.epoch
        || !group.contains_peer(envelope.sender_key_id.as_bytes())
        || !guard_contracts::envelope_lifetime_valid(envelope, std::time::SystemTime::now())
    {
        return None;
    }
    Some(encode(
        &group
            .sign_context_envelope(&receipt_bytes(envelope)?)
            .ok()?,
    ))
}

pub(in crate::agent_network_local) fn verifies_delivery(
    state: &State,
    envelope: &AgentNetworkCiphertextEnvelopeV1,
    proof: &str,
) -> bool {
    if state.recovery.required
        || state.device_key_id != envelope.sender_key_id
        || proof.len() != 86
        || !guard_contracts::envelope_lifetime_valid(envelope, std::time::SystemTime::now())
    {
        return false;
    }
    let (Ok(signature), Some(bytes), Ok(group)) = (
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(proof),
        receipt_bytes(envelope),
        restore_group(state, &envelope.network_id),
    ) else {
        return false;
    };
    group.require_active().is_ok()
        && group.current_epoch() == envelope.epoch
        && group.verify_peer_signature(envelope.recipient_key_id.as_bytes(), &bytes, &signature)
}
