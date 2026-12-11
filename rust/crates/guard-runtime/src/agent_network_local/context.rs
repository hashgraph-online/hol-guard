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
    record_local_context(state, package, verified_source, None)
}

fn record_local_context(
    state: &mut State,
    package: AgentNetworkContextPackageV1,
    verified_source: Option<VerifiedContextSource>,
    content_key: Option<ContextContentKey>,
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
    let receipts = &mut state.context_receipts;
    state.context_proposals.retain_mut(|proposal| {
        if context_is_current(&proposal.package, now)
            || (proposal.cigar_scope_id.is_some() && proposal.state == "quarantined")
        {
            return true;
        }
        if let Some(source) = proposal.verified_source.take() {
            push_retired_receipt(
                receipts,
                RetiredContextReceipt {
                    source,
                    package_id: std::mem::take(&mut proposal.package.package_id),
                    state: std::mem::take(&mut proposal.state),
                },
            );
        }
        false
    });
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

pub(super) fn context_is_current(
    package: &AgentNetworkContextPackageV1,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    chrono::DateTime::parse_from_rfc3339(&package.expires_at).is_ok_and(|expiry| expiry > now)
}

pub(crate) fn list_context(home: &Path) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let state = load(home);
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
        })),
    })
}

#[cfg(feature = "agent_network_mls")]
fn context_source_is_current(
    state: &State,
    proposal: &ContextProposal,
    source: &VerifiedContextSource,
) -> bool {
    !state.recovery.required
        && context_is_current(&proposal.package, chrono::Utc::now())
        && restore_group(state, &source.network_id).is_ok_and(|group| {
            group.require_active().is_ok() && group.contains_peer(source.sender_key_id.as_bytes())
        })
}

#[cfg(feature = "agent_network_mls")]
pub(super) fn preview_verified_context(state: &State, package_id: &str) -> (u16, Value) {
    let Some(proposal) = state
        .context_proposals
        .iter()
        .find(|proposal| proposal.package.package_id == package_id)
    else {
        return (404, json!({"error":"not_found"}));
    };
    let (Some(source), Some(key)) = (&proposal.verified_source, &proposal.content_key) else {
        return (404, json!({"error":"not_found"}));
    };
    if proposal.state != "quarantined" || !context_source_is_current(state, proposal, source) {
        return (409, json!({"error":"context_not_current"}));
    }
    match super::context_documents::open_documents(
        &source.network_id,
        &state.device_key_id,
        &proposal.package,
        key,
    ) {
        Ok(documents) => (200, json!({"package_id":package_id,"documents":documents})),
        Err(_) => (409, json!({"error":"context_not_current"})),
    }
}

/// Stage one authenticated peer proposal and its MLS receive state together.
/// The local caller has already passed the Network gate. The result is a
/// quarantine receipt and can never admit CIGAR evidence or execute work.
#[cfg(feature = "agent_network_mls")]
pub(super) fn quarantine_context(home: &Path, body: &Value) -> (u16, Value) {
    let invalid = || (400, json!({"error":"validation_failed"}));
    if !body.as_object().is_some_and(|body| body.len() == 3) {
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
    stage_context(home, source, &ciphertext, None)
}

#[cfg(feature = "agent_network_mls")]
pub(super) fn apply_relay_context(
    home: &Path,
    envelope: &AgentNetworkCiphertextEnvelopeV1,
) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    apply_relay_context_enabled(home, envelope)
}

#[cfg(feature = "agent_network_mls")]
pub(super) fn apply_relay_context_enabled(
    home: &Path,
    envelope: &AgentNetworkCiphertextEnvelopeV1,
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
    let (status, mut receipt) = stage_context(home, source, &ciphertext, Some(envelope));
    if status == 202 {
        receipt["message_id"] = json!(envelope.message_id);
    }
    (status, receipt)
}

#[cfg(feature = "agent_network_mls")]
fn stage_context(
    home: &Path,
    source: VerifiedContextSource,
    ciphertext: &[u8],
    envelope: Option<&AgentNetworkCiphertextEnvelopeV1>,
) -> (u16, Value) {
    let invalid = || (400, json!({"error":"validation_failed"}));
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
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
    let (status, response, changed) =
        record_local_context(&mut state, delivery.package, Some(source), content_key);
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
pub(super) fn context_envelope_signing_bytes(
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
    super::broker::membership_outbox::stamp_envelope(&mut envelope)?;
    let signature = group
        .sign_context_envelope(&context_envelope_signing_bytes(&envelope))
        .map_err(|_| (500, json!({"error":"network_context_signature_failed"})))?;
    envelope.signature = encode(&signature);
    envelope
        .validate()
        .map_err(|_| (400, json!({"error":"network_context_envelope_invalid"})))?;
    Ok(envelope)
}

/// The authenticated workspace actor supplies the persistent CIGAR sink.
#[cfg(feature = "agent_network_mls")]
pub(crate) struct CigarNetworkContextAdmission {
    pub(crate) package: Value,
    pub(crate) eligible: bool,
    pub(crate) documents: Option<(String, Vec<guard_context_assistance::ContextDocument>)>,
}

#[cfg(feature = "agent_network_mls")]
pub(crate) fn admit_verified_context(
    home: &Path,
    package_id: &str,
    scope_id: &str,
    admit: impl FnOnce(
        CigarNetworkContextAdmission,
    ) -> Result<(), guard_context_assistance::RuntimeError>,
) -> Result<Value, guard_context_assistance::RuntimeError> {
    gate(home).map_err(|_| guard_context_assistance::RuntimeError::ScopeDenied)?;
    admit_verified_context_enabled(home, package_id, scope_id, admit)
}

#[cfg(feature = "agent_network_mls")]
pub(super) fn admit_verified_context_enabled(
    home: &Path,
    package_id: &str,
    scope_id: &str,
    admit: impl FnOnce(
        CigarNetworkContextAdmission,
    ) -> Result<(), guard_context_assistance::RuntimeError>,
) -> Result<Value, guard_context_assistance::RuntimeError> {
    use guard_context_assistance::RuntimeError;

    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    let index = state
        .context_proposals
        .iter()
        .position(|proposal| proposal.package.package_id == package_id)
        .ok_or(RuntimeError::ScopeDenied)?;
    let proposal = &state.context_proposals[index];
    let source = proposal
        .verified_source
        .as_ref()
        .ok_or(RuntimeError::ScopeDenied)?;
    let response = || json!({"package_id":package_id,"state":"admitted"});
    if let Some(bound) = proposal.cigar_scope_id.as_deref() {
        if bound != scope_id {
            return Err(RuntimeError::ContextConflict);
        }
        if proposal.state == "admitted" {
            return Ok(response());
        }
    }
    if proposal.state != "quarantined" || state.recovery.required {
        return Err(RuntimeError::ContextConflict);
    }
    let eligible = context_source_is_current(&state, proposal, source);
    if !eligible && (proposal.cigar_scope_id.is_none() || proposal.content_key.is_some()) {
        return Err(RuntimeError::ContextStale);
    }
    let documents = proposal
        .content_key
        .as_ref()
        .map(|key| {
            let documents = super::context_documents::open_documents(
                &source.network_id,
                &state.device_key_id,
                &proposal.package,
                key,
            )
            .map_err(|_| RuntimeError::RequestInvalid)?;
            Ok::<_, RuntimeError>((
                super::context_documents::workspace_source(&source.network_id, package_id),
                documents,
            ))
        })
        .transpose()?;
    let mut package =
        serde_json::to_value(&proposal.package).map_err(|_| RuntimeError::RequestInvalid)?;
    package["network_id"] = json!(source.network_id);
    // Commit the destination first. If either process exits during admission,
    // the retry can only reconcile this package in the same workspace.
    state.context_proposals[index].cigar_scope_id = Some(scope_id.into());
    save(home, &state).map_err(|_| RuntimeError::StorageOutcomeUnknown)?;
    admit(CigarNetworkContextAdmission {
        package,
        eligible,
        documents,
    })?;
    state.context_proposals[index].state = "admitted".into();
    state.context_proposals[index].content_key = None;
    save(home, &state).map_err(|_| RuntimeError::StorageOutcomeUnknown)?;
    Ok(response())
}
