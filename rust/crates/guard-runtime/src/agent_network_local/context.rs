use super::core::{gate, load, save};
#[cfg(feature = "agent_network_mls")]
use super::delivery::bounded_ascii;
#[cfg(feature = "agent_network_mls")]
use super::delivery::envelope_signing_bytes;
#[cfg(feature = "agent_network_mls")]
use super::mls_lifecycle::{decode, encode, network_mut, restore_group};
use super::*;
#[cfg(feature = "agent_network_mls")]
use crate::agent_network_mls::decrypt_application;

pub(crate) fn propose_context(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    #[cfg(feature = "agent_network_mls")]
    if body.get("mls_ciphertext").is_some() {
        return quarantine_context(home, body);
    }
    let package: AgentNetworkContextPackageV1 = match serde_json::from_value(body.clone()) {
        Ok(value) => value,
        Err(_) => return (400, json!({"error":"validation_failed"})),
    };
    if package.validate().is_err() {
        return (400, json!({"error":"validation_failed"}));
    }
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    let (status, response, changed) = record_context(&mut state, package, None);
    if changed {
        if let Err(error) = save(home, &state) {
            return (500, json!({"error":error}));
        }
    }
    (status, response)
}

pub(super) fn record_context(
    state: &mut State,
    package: AgentNetworkContextPackageV1,
    verified_source: Option<VerifiedContextSource>,
) -> (u16, Value, bool) {
    record_local_context(state, package, verified_source, None, None)
}

fn record_local_context(
    state: &mut State,
    package: AgentNetworkContextPackageV1,
    verified_source: Option<VerifiedContextSource>,
    content_key: Option<ContextContentKey>,
    relay_receipt: Option<ContextRelayReceipt>,
) -> (u16, Value, bool) {
    let now = chrono::Utc::now();
    if !context_is_current(&package, now) {
        let Some(source) = verified_source else {
            return (409, json!({"error":"context_expired"}), false);
        };
        let receipt = context_receipt(&package.package_id, "expired", false);
        push_retired_receipt(
            &mut state.context_receipts,
            RetiredContextReceipt {
                source,
                package_id: package.package_id,
                state: "expired".into(),
                cigar_scope_id: None,
                relay_receipt: None,
            },
        );
        return (202, receipt, true);
    }
    if let Some(existing) = state
        .context_proposals
        .iter()
        .find(|item| item.package.package_id == package.package_id)
    {
        if existing.package != package || existing.verified_source != verified_source {
            return (409, json!({"error":"context_package_conflict"}), false);
        }
        return (
            202,
            context_receipt(&package.package_id, &existing.state, true),
            false,
        );
    }
    if state
        .context_receipts
        .iter()
        .any(|receipt| receipt.package_id == package.package_id && receipt.state != "expired")
    {
        return (409, json!({"error":"context_package_conflict"}), false);
    }
    retire_expired_context(state, now);
    if state.context_proposals.len() >= MAX_CONTEXT_PROPOSALS {
        return (429, json!({"error":"context_quota"}), false);
    }
    let package_id = package.package_id.clone();
    state.context_proposals.push(ContextProposal {
        package,
        state: "quarantined".into(),
        verified_source,
        content_key,
        cigar_scope_id: None,
        cigar_source_installed: false,
        relay_receipt,
    });
    (
        202,
        context_receipt(&package_id, "quarantined", false),
        true,
    )
}

fn context_receipt(package_id: &str, state: &str, deduplicated: bool) -> Value {
    json!({"package_id":package_id,"state":state,"deduplicated":deduplicated})
}

fn push_retired_receipt(receipts: &mut Vec<RetiredContextReceipt>, receipt: RetiredContextReceipt) {
    if receipts.len() == MAX_CONTEXT_RECEIPTS {
        receipts.remove(0);
    }
    receipts.push(receipt);
}

pub(super) fn retire_expired_context(
    state: &mut State,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    let original_len = state.context_proposals.len();
    let receipts = &mut state.context_receipts;
    state.context_proposals.retain_mut(|proposal| {
        if context_is_current(&proposal.package, now) {
            return true;
        }
        if let Some(source) = proposal.verified_source.take() {
            let terminal_state = if proposal.state == "quarantined" {
                "expired".into()
            } else {
                std::mem::take(&mut proposal.state)
            };
            // Keep exact retry metadata. CIGAR owns its independent journal,
            // and Guard never reopens expired evidence into a project.
            push_retired_receipt(
                receipts,
                RetiredContextReceipt {
                    source,
                    package_id: std::mem::take(&mut proposal.package.package_id),
                    relay_receipt: proposal
                        .relay_receipt
                        .take()
                        .filter(|receipt| terminal_state == "admitted" && !receipt.displayed),
                    state: terminal_state,
                    cigar_scope_id: proposal.cigar_scope_id.take(),
                },
            );
        }
        false
    });
    state.context_proposals.len() != original_len
}

pub(super) fn context_is_current(
    package: &AgentNetworkContextPackageV1,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    chrono::DateTime::parse_from_rfc3339(&package.expires_at).is_ok_and(|expiry| expiry > now)
}

// Call under NETWORK_STATE_LOCK so a replay sees the same durable outcome as a list.
fn load_current_context(home: &Path) -> Result<State, (u16, Value)> {
    let mut state = load(home);
    if retire_expired_context(&mut state, chrono::Utc::now()) {
        save(home, &state).map_err(|error| (500, json!({"error":error})))?;
    }
    Ok(state)
}

pub(crate) fn list_context(home: &Path) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let state = match load_current_context(home) {
        Ok(state) => state,
        Err(answer) => return answer,
    };
    let items: Vec<_> = state
        .context_proposals
        .iter()
        .map(proposal_metadata)
        .collect();
    (200, json!({"items":items,"plaintext":false}))
}

pub(super) fn proposal_metadata(proposal: &ContextProposal) -> Value {
    let package = &proposal.package;
    json!({
        "package":{
            "package_id":package.package_id,"source_digest":package.source_digest,
            "revision":package.revision,"disclosure_class":package.disclosure_class,
            "expires_at":package.expires_at,
        },
        "state":proposal.state,
        "cigar_scope_id":proposal.cigar_scope_id,
        "contains_local_evidence":proposal.content_key.is_some(),
        "verified_source":proposal.verified_source.as_ref().map(|source| json!({
            "network_id":source.network_id,"sender_key_id":source.sender_key_id,
            "ciphertext_digest":source.ciphertext_digest,
        })),
    })
}

/// Stage one authenticated peer proposal and its MLS receive state together.
/// The local caller has already passed the Network gate. The result is a
/// quarantine receipt and can never admit CIGAR evidence or execute work.
#[cfg(feature = "agent_network_mls")]
pub(super) fn quarantine_context(home: &Path, body: &Value) -> (u16, Value) {
    let invalid = || (400, json!({"error":"validation_failed"}));
    if body.as_object().is_none_or(|body| body.len() != 3) {
        return invalid();
    }
    let Some(network_id) = bounded_ascii(body.get("network_id"), 128) else {
        return invalid();
    };
    let Some(sender_key_id) = bounded_ascii(body.get("sender_key_id"), 256) else {
        return invalid();
    };
    let Some(ciphertext) = decode(body.get("mls_ciphertext"), 128 * 1024) else {
        return invalid();
    };
    let source = VerifiedContextSource {
        network_id,
        sender_key_id,
        ciphertext_digest: hex::encode(Sha256::digest(&ciphertext)),
        relay_envelope_digest: None,
    };
    stage_context(home, source, &ciphertext, None, None)
}

#[cfg(feature = "agent_network_mls")]
pub(super) fn apply_relay_context(
    home: &Path,
    envelope: &AgentNetworkCiphertextEnvelopeV1,
    runtime_id: &str,
) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    apply_relay_context_enabled(home, envelope, Some(runtime_id))
}

#[cfg(feature = "agent_network_mls")]
pub(super) fn apply_relay_context_enabled(
    home: &Path,
    envelope: &AgentNetworkCiphertextEnvelopeV1,
    runtime_id: Option<&str>,
) -> (u16, Value) {
    if envelope.conversation_id.as_deref()
        != Some(guard_command::agent_network_transport::CONTEXT_CONVERSATION_ID)
        || !guard_command::agent_network_transport::is_uuid(&envelope.message_id)
        || envelope.validate().is_err()
    {
        return (400, json!({"error":"network_context_envelope_invalid"}));
    }
    let Ok(ciphertext) =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&envelope.ciphertext)
    else {
        return (400, json!({"error":"network_context_ciphertext_invalid"}));
    };
    if ciphertext.is_empty()
        || ciphertext.len() > guard_contracts::AGENT_NETWORK_MAX_CIPHERTEXT_BYTES
    {
        return (400, json!({"error":"network_context_ciphertext_invalid"}));
    }
    let Ok(encoded) = serde_json::to_vec(envelope) else {
        return (400, json!({"error":"network_context_envelope_invalid"}));
    };
    let source = VerifiedContextSource {
        network_id: envelope.network_id.clone(),
        sender_key_id: envelope.sender_key_id.clone(),
        ciphertext_digest: hex::encode(Sha256::digest(&ciphertext)),
        relay_envelope_digest: Some(hex::encode(Sha256::digest(encoded))),
    };
    let relay_receipt = runtime_id.map(|runtime_id| ContextRelayReceipt {
        runtime_id: runtime_id.to_owned(),
        message_id: envelope.message_id.clone(),
        expires_at: envelope.expires_at.clone(),
        last_attempt_sequence: 0,
        displayed: false,
    });
    let (status, mut receipt) =
        stage_context(home, source, &ciphertext, Some(envelope), relay_receipt);
    if status == 202 {
        receipt["message_id"] = json!(envelope.message_id);
        if runtime_id.is_some() {
            if let Some(proof) = sign_delivery(home, envelope) {
                receipt["peer_signature"] = json!(proof);
            }
        }
    }
    (status, receipt)
}

// Bind the complete signed envelope, including both endpoint IDs, epoch and ciphertext.
#[cfg(feature = "agent_network_mls")]
fn receipt_bytes(envelope: &AgentNetworkCiphertextEnvelopeV1) -> Option<Vec<u8>> {
    let mut bytes = b"hol-agent-network/context-receipt/v1\0".to_vec();
    bytes.extend(Sha256::digest(serde_json::to_vec(envelope).ok()?));
    Some(bytes)
}

// Only called after durable quarantine or a byte-identical, previously verified replay.
#[cfg(feature = "agent_network_mls")]
fn sign_delivery(home: &Path, envelope: &AgentNetworkCiphertextEnvelopeV1) -> Option<String> {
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

#[cfg(feature = "agent_network_mls")]
pub(super) fn verifies_delivery(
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

#[cfg(feature = "agent_network_mls")]
fn stage_context(
    home: &Path,
    source: VerifiedContextSource,
    ciphertext: &[u8],
    envelope: Option<&AgentNetworkCiphertextEnvelopeV1>,
    relay_receipt: Option<ContextRelayReceipt>,
) -> (u16, Value) {
    let invalid = || (400, json!({"error":"validation_failed"}));
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = match load_current_context(home) {
        Ok(state) => state,
        Err(answer) => return answer,
    };
    // An exact replay returns the stored outcome without reopening the proposal
    // or consuming MLS receive state again.
    if let Some(record) = state
        .context_proposals
        .iter()
        .find(|record| record.verified_source.as_ref() == Some(&source))
    {
        return (
            202,
            context_receipt(&record.package.package_id, &record.state, true),
        );
    }
    if let Some(receipt) = state
        .context_receipts
        .iter()
        .find(|receipt| receipt.source == source)
    {
        return (
            202,
            context_receipt(&receipt.package_id, &receipt.state, true),
        );
    }
    let mut group = match restore_group(&state, &source.network_id) {
        Ok(group) => group,
        Err(answer) => return answer,
    };
    let sender = source.sender_key_id.as_bytes();
    if group.require_active().is_err() || !group.contains_peer(sender) {
        return (403, json!({"error":"network_mls_sender_unavailable"}));
    }
    if let Some(envelope) = envelope {
        if envelope.recipient_key_id != state.device_key_id {
            return (
                403,
                json!({"error":"network_mls_context_recipient_mismatch"}),
            );
        }
        if !guard_contracts::envelope_lifetime_valid(envelope, std::time::SystemTime::now())
            || envelope.epoch != group.current_epoch()
        {
            return (409, json!({"error":"network_context_envelope_not_current"}));
        }
        let signature_valid = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&envelope.signature)
            .is_ok_and(|signature| {
                group.verify_peer_signature(
                    sender,
                    &context_envelope_signing_bytes(envelope),
                    &signature,
                )
            });
        if !signature_valid {
            return (
                403,
                json!({"error":"network_context_envelope_signature_invalid"}),
            );
        }
    }
    let Ok(plaintext) = decrypt_application(&mut group, ciphertext, Some(sender)) else {
        return (403, json!({"error":"network_mls_context_unverified"}));
    };
    let plaintext = Zeroizing::new(plaintext);
    let Ok(mut delivery) =
        serde_json::from_slice::<guard_contracts::AgentNetworkContextDeliveryV1>(&plaintext)
    else {
        return invalid();
    };
    let content_key = delivery.content_key.take().map(ContextContentKey);
    if delivery.recipient_key_id != state.device_key_id {
        return (
            403,
            json!({"error":"network_mls_context_recipient_mismatch"}),
        );
    }
    if delivery.package.validate().is_err() {
        return invalid();
    }
    if context_is_current(&delivery.package, chrono::Utc::now()) {
        if let Some(key) = &content_key {
            if super::context_documents::verify(
                &group,
                &source,
                &delivery.recipient_key_id,
                &delivery.package,
                key,
            )
            .is_err()
            {
                return (403, json!({"error":"network_context_package_unverified"}));
            }
        }
    }
    let network_id = source.network_id.clone();
    let (status, response, changed) = record_local_context(
        &mut state,
        delivery.package,
        Some(source),
        content_key,
        relay_receipt,
    );
    if !changed {
        return (status, response);
    }
    let Ok(snapshot) = group.snapshot() else {
        return (500, json!({"error":"network_mls_snapshot_failed"}));
    };
    let Some(network) = network_mut(&mut state, &network_id) else {
        return (404, json!({"error":"network_not_found"}));
    };
    network.mls_snapshot = Some(encode(&snapshot));
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (status, response)
}

#[cfg(feature = "agent_network_mls")]
pub(in crate::agent_network_local) fn context_envelope_signing_bytes(
    envelope: &AgentNetworkCiphertextEnvelopeV1,
) -> Vec<u8> {
    let mut bytes = b"hol-agent-network-context-envelope|v1|".to_vec();
    bytes.extend(envelope_signing_bytes(envelope));
    bytes
}

#[cfg(feature = "agent_network_mls")]
pub(super) fn prepare_context_envelope(
    network_id: &str,
    sender_key_id: &str,
    recipient_key_id: String,
    group: &crate::agent_network_mls::LocalMlsGroup,
    ciphertext: &[u8],
    expires_at: Option<&str>,
) -> Result<AgentNetworkCiphertextEnvelopeV1, (u16, Value)> {
    if ciphertext.len() > guard_contracts::AGENT_NETWORK_MAX_CIPHERTEXT_BYTES {
        return Err((400, json!({"error":"network_context_ciphertext_too_large"})));
    }
    let mut envelope = AgentNetworkCiphertextEnvelopeV1 {
        schema_version: AGENT_NETWORK_ENVELOPE_SCHEMA_V1.into(),
        protocol_version: guard_contracts::AGENT_NETWORK_PROTOCOL_VERSION_V1.into(),
        network_id: network_id.into(),
        conversation_id: Some(
            guard_command::agent_network_transport::CONTEXT_CONVERSATION_ID.into(),
        ),
        message_id: String::new(),
        sender_key_id: sender_key_id.into(),
        recipient_key_id,
        epoch: group.current_epoch(),
        nonce: String::new(),
        ciphertext: encode(ciphertext),
        aad_sha256: String::new(),
        idempotency_key: String::new(),
        created_at: String::new(),
        expires_at: String::new(),
        signature: String::new(),
    };
    super::delivery::stamp_envelope(&mut envelope, expires_at)?;
    let signature = group
        .sign_context_envelope(&context_envelope_signing_bytes(&envelope))
        .map_err(|_| (500, json!({"error":"network_context_signature_failed"})))?;
    envelope.signature = encode(&signature);
    envelope
        .validate()
        .map_err(|_| (400, json!({"error":"network_context_envelope_invalid"})))?;
    Ok(envelope)
}
