use base64::Engine;
use guard_contracts::{
    AgentNetworkCiphertextEnvelopeV1, AgentNetworkContextPackageV1,
    AGENT_NETWORK_ENVELOPE_SCHEMA_V1,
};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;
#[cfg(feature = "agent_network_mls")]
use zeroize::Zeroize;
use zeroize::Zeroizing;

const SECRET_ID: &str = "agent_network/local_state_v1";
const SCHEMA: &str = "guard-agent-network-local-state/v1";
const MAX_NETWORKS: usize = 64;
const MAX_PENDING_ENVELOPES: usize = 1000;
const MAX_CONTEXT_PROPOSALS: usize = 1000;
const MAX_REPLAY_RECORDS: usize = 4096;
const MAX_HOOK_EFFECTS: usize = 4096;
const MAX_AUDIT_RECORDS: usize = 4096;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    schema_version: String,
    device_key_id: String,
    device_secret: String,
    networks: Vec<Network>,
    pending: Vec<AgentNetworkCiphertextEnvelopeV1>,
    #[serde(default)]
    context_proposals: Vec<ContextProposal>,
    #[serde(default)]
    replay: Vec<ReplayRecord>,
    #[serde(default)]
    epochs: Vec<NetworkEpoch>,
    #[serde(default)]
    hook_effects: Vec<HookEffectReceipt>,
    #[serde(default)]
    work: Vec<WorkRecord>,
    #[serde(default)]
    agents: Vec<AgentRecord>,
    #[serde(default)]
    audit: Vec<AuditRecord>,
    #[serde(default)]
    recovery: RecoveryState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextProposal {
    package: AgentNetworkContextPackageV1,
    state: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Network {
    network_id: String,
    display_name: String,
    created_at: String,
    #[serde(default)]
    owner_public_key: Option<String>,
    #[serde(default)]
    owner_fingerprint_sha256: Option<String>,
    #[cfg(feature = "agent_network_mls")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mls_snapshot: Option<String>,
}

#[cfg(feature = "agent_network_mls")]
impl Drop for Network {
    fn drop(&mut self) {
        self.mls_snapshot.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayRecord {
    network_id: String,
    message_id: String,
    idempotency_key: String,
    epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkEpoch {
    network_id: String,
    epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HookEffectReceipt {
    effect_digest: String,
    state: String,
    created_at: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkRecord {
    request: guard_contracts::AgentNetworkWorkRequestV1,
    state: String,
    approval_digest: Option<String>,
    handoff_digest: Option<String>,
    result_digest: Option<String>,
    created_at: String,
    updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentRecord {
    agent_id: String,
    network_id: String,
    display_name: String,
    provider: String,
    fingerprint_sha256: String,
    capability_digest: String,
    #[serde(default)]
    public_key: Option<String>,
    state: String,
    registered_at: String,
    last_seen_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditRecord {
    event_id: String,
    action: String,
    target_digest: String,
    outcome: String,
    at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryState {
    required: bool,
    reason_code: Option<String>,
    acknowledged_at: Option<String>,
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}
fn fresh() -> State {
    let secret = hex::encode(crate::encrypted_secret_store::random_bytes(32));
    let mut device_digest = Sha256::new();
    device_digest.update(secret.as_bytes());
    let device_digest = hex::encode(device_digest.finalize());
    State {
        schema_version: SCHEMA.into(),
        device_key_id: format!("device-{}", &device_digest[..16]),
        device_secret: secret,
        networks: Vec::new(),
        pending: Vec::new(),
        context_proposals: Vec::new(),
        replay: Vec::new(),
        epochs: Vec::new(),
        hook_effects: Vec::new(),
        work: Vec::new(),
        agents: Vec::new(),
        audit: Vec::new(),
        recovery: RecoveryState::default(),
    }
}
fn recovery_state(reason: &str) -> State {
    let mut state = fresh();
    state.recovery = RecoveryState {
        required: true,
        reason_code: Some(reason.to_owned()),
        acknowledged_at: None,
    };
    state
}
fn load(home: &Path) -> State {
    let mut store = crate::encrypted_secret_store::EncryptedFileSecretStore::new(home);
    let Some(value) = store.get_secret(SECRET_ID) else {
        return fresh();
    };
    let value = Zeroizing::new(value);
    serde_json::from_str(value.as_str())
        .ok()
        .filter(|state: &State| {
            state.schema_version == SCHEMA
                && state.networks.len() <= MAX_NETWORKS
                && state.pending.len() <= MAX_PENDING_ENVELOPES
                && state.context_proposals.len() <= MAX_CONTEXT_PROPOSALS
                && state.replay.len() <= MAX_REPLAY_RECORDS
                && state.epochs.len() <= MAX_NETWORKS
                && state.hook_effects.len() <= MAX_HOOK_EFFECTS
                && state.work.len() <= 1000
                && state.agents.len() <= 256
                && state.audit.len() <= MAX_AUDIT_RECORDS
        })
        .unwrap_or_else(|| recovery_state("local_state_invalid"))
}
fn save(home: &Path, state: &State) -> Result<(), &'static str> {
    let encoded =
        Zeroizing::new(serde_json::to_string(state).map_err(|_| "network_state_encode_failed")?);
    let mut store = crate::encrypted_secret_store::EncryptedFileSecretStore::new(home);
    store
        .set_secret(SECRET_ID, &encoded)
        .map_err(|_| "network_state_write_failed")
}
fn gate(home: &Path) -> Result<(), (u16, Value)> {
    if !crate::guard_config_load::network_alpha_eligible() {
        return Err((404, json!({"error":"not_found"})));
    }
    if !crate::guard_config_load::agent_networks_enabled(home) {
        return Err((403, json!({"error":"feature_disabled"})));
    }
    Ok(())
}

pub(super) fn status(home: &Path) -> (u16, Value) {
    if !crate::guard_config_load::network_alpha_eligible() {
        return (404, json!({"error":"not_found"}));
    }
    let enabled = crate::guard_config_load::agent_networks_enabled(home);
    if !enabled {
        return (
            200,
            json!({"schema_version":AGENT_NETWORK_ENVELOPE_SCHEMA_V1,"alpha_eligible":true,"enabled":false,"device_key_id":null,"networks":0,"pending_envelopes":0,"agents":0,"work":0,"hook_effects":0,"audit":0,"recovery_required":false,"secure_storage":"encrypted_local_state","capability":"alpha","broker":"ciphertext-only"}),
        );
    }
    let state = load(home);
    (
        200,
        json!({"schema_version":AGENT_NETWORK_ENVELOPE_SCHEMA_V1,"alpha_eligible":true,"enabled":true,"device_key_id":state.device_key_id,"networks":state.networks.len(),"pending_envelopes":state.pending.len(),"agents":state.agents.len(),"work":state.work.len(),"hook_effects":state.hook_effects.len(),"audit":state.audit.len(),"recovery_required":state.recovery.required,"secure_storage":"encrypted_local_state","capability":"alpha","broker":"ciphertext-only"}),
    )
}

/// Return the release-signed capability provisioned by the alpha artifact.
/// The runtime never manufactures a release assertion or private signing key.
pub(super) fn capability(home: &Path) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let Some(encoded) = std::env::var("HOL_GUARD_AGENT_NETWORK_CAPABILITY").ok() else {
        return (503, json!({"error":"alpha_capability_unavailable"}));
    };
    let capability: guard_contracts::AgentNetworkAlphaCapabilityV1 =
        match serde_json::from_str(&encoded) {
            Ok(value) => value,
            Err(_) => return (503, json!({"error":"alpha_capability_invalid"})),
        };
    if capability.validate().is_err()
        || option_env!("HOL_GUARD_PACKAGE_VERSION") != Some(capability.package_version.as_str())
        || capability.build_identity != crate::BUILD_SHA
        || chrono::DateTime::parse_from_rfc3339(&capability.issued_at)
            .map(|issued| issued.with_timezone(&chrono::Utc) > chrono::Utc::now())
            .unwrap_or(true)
        || chrono::DateTime::parse_from_rfc3339(&capability.expires_at)
            .map(|expires| expires.with_timezone(&chrono::Utc) <= chrono::Utc::now())
            .unwrap_or(true)
    {
        return (503, json!({"error":"alpha_capability_invalid"}));
    }
    (
        200,
        serde_json::to_value(capability)
            .unwrap_or_else(|_| json!({"error":"alpha_capability_invalid"})),
    )
}
pub(super) fn create(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    create_enabled(home, body)
}

fn create_enabled(home: &Path, body: &Value) -> (u16, Value) {
    let Some(name) = body
        .get("display_name")
        .and_then(Value::as_str)
        .map(str::trim)
    else {
        return (400, json!({"error":"validation_failed"}));
    };
    if name.is_empty() || name.len() > 120 || !name.is_ascii() {
        return (400, json!({"error":"validation_failed"}));
    }
    let mut state = load(home);
    if state.recovery.required {
        return (409, json!({"error":"network_recovery_required"}));
    }
    if state.networks.len() >= MAX_NETWORKS {
        return (429, json!({"error":"network_quota"}));
    }
    let id = format!(
        "network-{}",
        hex::encode(crate::encrypted_secret_store::random_bytes(16))
    );
    let Some(owner_public_key) = invite_public_key(&state.device_secret) else {
        return (409, json!({"error":"network_recovery_required"}));
    };
    let owner_fingerprint_sha256 = invite_public_key_fingerprint(&owner_public_key);
    #[cfg(feature = "agent_network_mls")]
    let mls_snapshot = {
        use crate::agent_network_mls::LocalMlsMember;
        let Ok(snapshot) = LocalMlsMember::new(state.device_key_id.as_bytes())
            .and_then(|member| member.create_group(id.as_bytes()))
            .and_then(|group| group.snapshot())
        else {
            return (500, json!({"error":"network_group_create_failed"}));
        };
        Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(snapshot.as_slice()))
    };
    state.networks.push(Network {
        network_id: id.clone(),
        display_name: name.into(),
        created_at: now(),
        owner_public_key: Some(owner_public_key.clone()),
        owner_fingerprint_sha256: Some(owner_fingerprint_sha256.clone()),
        #[cfg(feature = "agent_network_mls")]
        mls_snapshot,
    });
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    let mut fingerprint = Sha256::new();
    fingerprint.update(state.device_key_id.as_bytes());
    let invite_id = format!(
        "invite-{}",
        hex::encode(crate::encrypted_secret_store::random_bytes(8))
    );
    let expires_at = (chrono::Utc::now() + chrono::Duration::minutes(10))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let signature = invite_signature(&state.device_secret, &id, name, &invite_id, &expires_at);
    (
        201,
        json!({
            "network_id": id,
            "device_key_id": state.device_key_id,
            "device_fingerprint": hex::encode(fingerprint.finalize()),
            "join_uri": "hol-guard-desktop://networks/join",
            "invite": {"network_id": id, "display_name": name, "invite_id": invite_id, "expires_at": expires_at, "owner_public_key": owner_public_key, "owner_fingerprint_sha256": owner_fingerprint_sha256, "signature": signature}
        }),
    )
}

pub(super) fn join(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let Some(network_id) = bounded_ascii(body.get("network_id"), 128) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(display_name) = bounded_ascii(body.get("display_name"), 120) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(invite_id) = bounded_ascii(body.get("invite_id"), 128) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(expires_at) = bounded_ascii(body.get("expires_at"), 64) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(signature) = bounded_ascii(body.get("signature"), 64) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(owner_public_key) = bounded_ascii(body.get("owner_public_key"), 64) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(owner_fingerprint_sha256) = bounded_ascii(body.get("owner_fingerprint_sha256"), 64)
    else {
        return (400, json!({"error":"owner_fingerprint_required"}));
    };
    let Some(confirmed_owner_fingerprint_sha256) =
        bounded_ascii(body.get("confirmed_owner_fingerprint_sha256"), 64)
    else {
        return (
            400,
            json!({"error":"owner_fingerprint_confirmation_required"}),
        );
    };
    if !is_digest(&owner_fingerprint_sha256)
        || confirmed_owner_fingerprint_sha256 != owner_fingerprint_sha256
    {
        return (400, json!({"error":"owner_fingerprint_mismatch"}));
    }
    let Some(public_key) = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&owner_public_key)
        .ok()
    else {
        return (400, json!({"error":"invite_key_invalid"}));
    };
    let Some(signature_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&signature)
        .ok()
    else {
        return (400, json!({"error":"invite_signature_invalid"}));
    };
    if public_key.len() != 32
        || signature_bytes.len() != 64
        || chrono::DateTime::parse_from_rfc3339(&expires_at)
            .map(|expiry| expiry.with_timezone(&chrono::Utc) <= chrono::Utc::now())
            .unwrap_or(true)
    {
        return (400, json!({"error":"invite_expired_or_invalid"}));
    }
    if invite_public_key_fingerprint(&owner_public_key) != owner_fingerprint_sha256 {
        return (403, json!({"error":"owner_fingerprint_mismatch"}));
    }
    if UnparsedPublicKey::new(&ED25519, &public_key)
        .verify(
            &invite_signing_bytes(
                &network_id,
                &display_name,
                &invite_id,
                &expires_at,
                &owner_fingerprint_sha256,
            ),
            &signature_bytes,
        )
        .is_err()
    {
        return (403, json!({"error":"invite_signature_invalid"}));
    }
    let mut state = load(home);
    if state
        .networks
        .iter()
        .any(|network| network.network_id == network_id)
    {
        return (
            202,
            json!({"network_id":network_id,"deduplicated":true,"state":"joined","plaintext":false}),
        );
    }
    if state.networks.len() >= MAX_NETWORKS {
        return (429, json!({"error":"network_quota"}));
    }
    state.networks.push(Network {
        network_id: network_id.clone(),
        display_name,
        created_at: now(),
        owner_public_key: Some(owner_public_key),
        owner_fingerprint_sha256: Some(owner_fingerprint_sha256),
        #[cfg(feature = "agent_network_mls")]
        mls_snapshot: None,
    });
    audit_event(&mut state, "network_joined", &invite_id, "joined");
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (
        201,
        json!({"network_id":network_id,"invite_id":invite_id,"state":"joined","deduplicated":false,"plaintext":false}),
    )
}

fn invite_signing_bytes(
    network_id: &str,
    display_name: &str,
    invite_id: &str,
    expires_at: &str,
    owner_fingerprint_sha256: &str,
) -> Vec<u8> {
    let fields = [
        network_id,
        display_name,
        invite_id,
        expires_at,
        owner_fingerprint_sha256,
    ];
    let mut bytes = b"hol-agent-network-invite|v2|".to_vec();
    for field in fields {
        bytes.extend((field.len() as u32).to_be_bytes());
        bytes.extend(field.as_bytes());
    }
    bytes
}

fn invite_key_pair(device_secret: &str) -> Option<Ed25519KeyPair> {
    let seed = hex::decode(device_secret).ok()?;
    Ed25519KeyPair::from_seed_unchecked(&seed).ok()
}

fn invite_public_key(device_secret: &str) -> Option<String> {
    Some(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(invite_key_pair(device_secret)?.public_key().as_ref()),
    )
}

fn invite_public_key_fingerprint(owner_public_key: &str) -> String {
    let mut digest = Sha256::new();
    if let Ok(public_key) =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(owner_public_key)
    {
        digest.update(public_key);
    }
    hex::encode(digest.finalize())
}

fn invite_signature(
    device_secret: &str,
    network_id: &str,
    display_name: &str,
    invite_id: &str,
    expires_at: &str,
) -> String {
    let owner_public_key = invite_public_key(device_secret).unwrap_or_default();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        invite_key_pair(device_secret)
            .expect("device secret is a 32-byte seed")
            .sign(&invite_signing_bytes(
                network_id,
                display_name,
                invite_id,
                expires_at,
                &invite_public_key_fingerprint(&owner_public_key),
            )),
    )
}
pub(super) fn admit(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let envelope: AgentNetworkCiphertextEnvelopeV1 = match serde_json::from_value(body.clone()) {
        Ok(value) => value,
        Err(_) => return (400, json!({"error":"validation_failed"})),
    };
    if envelope.validate().is_err() {
        return (400, json!({"error":"validation_failed"}));
    }
    if !guard_contracts::envelope_lifetime_valid(&envelope, std::time::SystemTime::now()) {
        return (400, json!({"error":"message_expired_or_invalid_lifetime"}));
    }
    let mut state = load(home);
    if !state
        .networks
        .iter()
        .any(|network| network.network_id == envelope.network_id)
    {
        return (403, json!({"error":"network_membership_required"}));
    }
    let Some(sender) = state.agents.iter().find(|agent| {
        agent.agent_id == envelope.sender_key_id
            && agent.network_id == envelope.network_id
            && agent.state == "paired"
            && agent.public_key.is_some()
    }) else {
        return (403, json!({"error":"sender_not_paired"}));
    };
    let Some(public_key) = sender.public_key.as_deref().and_then(|value| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(value)
            .ok()
    }) else {
        return (403, json!({"error":"sender_key_invalid"}));
    };
    let mut unsigned = envelope.clone();
    unsigned.signature.clear();
    let signing_bytes = serde_json::to_vec(&unsigned).unwrap_or_default();
    let Some(signature) = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&envelope.signature)
        .ok()
    else {
        return (400, json!({"error":"invalid_signature"}));
    };
    if ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_key)
        .verify(&signing_bytes, &signature)
        .is_err()
    {
        return (403, json!({"error":"signature_invalid"}));
    }
    let (status, body, changed) = record_envelope(&mut state, envelope);
    if !changed {
        return (status, body);
    }
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (status, body)
}

fn record_envelope(
    state: &mut State,
    envelope: AgentNetworkCiphertextEnvelopeV1,
) -> (u16, Value, bool) {
    let current_epoch = state
        .epochs
        .iter()
        .find(|item| item.network_id == envelope.network_id)
        .map(|item| item.epoch);
    if current_epoch.is_some_and(|epoch| envelope.epoch < epoch) {
        return (409, json!({"error":"stale_epoch"}), false);
    }
    if let Some(existing) = state.replay.iter().find(|item| {
        item.network_id == envelope.network_id && item.idempotency_key == envelope.idempotency_key
    }) {
        if existing.message_id == envelope.message_id {
            return (
                202,
                json!({"message_id":existing.message_id,"deduplicated":true,"state":"accepted"}),
                false,
            );
        }
        return (409, json!({"error":"idempotency_conflict"}), false);
    }
    if let Some(existing) = state.replay.iter().find(|item| {
        item.network_id == envelope.network_id && item.message_id == envelope.message_id
    }) {
        return if existing.idempotency_key == envelope.idempotency_key {
            (
                202,
                json!({"message_id":existing.message_id,"deduplicated":true,"state":"accepted"}),
                false,
            )
        } else {
            (409, json!({"error":"message_replay_conflict"}), false)
        };
    }
    if state.pending.len() >= MAX_PENDING_ENVELOPES {
        state.pending.remove(0);
    }
    if state.replay.len() >= MAX_REPLAY_RECORDS {
        state.replay.remove(0);
    }
    if let Some(epoch) = state
        .epochs
        .iter_mut()
        .find(|item| item.network_id == envelope.network_id)
    {
        epoch.epoch = envelope.epoch;
    } else {
        state.epochs.push(NetworkEpoch {
            network_id: envelope.network_id.clone(),
            epoch: envelope.epoch,
        });
    }
    let id = envelope.message_id.clone();
    state.replay.push(ReplayRecord {
        network_id: envelope.network_id.clone(),
        message_id: envelope.message_id.clone(),
        idempotency_key: envelope.idempotency_key.clone(),
        epoch: envelope.epoch,
    });
    state.pending.push(envelope);
    (
        202,
        json!({"message_id":id,"deduplicated":false,"state":"accepted"}),
        true,
    )
}
pub(super) fn list(home: &Path) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    (200, json!({"items":load(home).pending,"plaintext":false}))
}

pub(super) fn propose_context(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let package: AgentNetworkContextPackageV1 = match serde_json::from_value(body.clone()) {
        Ok(value) => value,
        Err(_) => return (400, json!({"error":"validation_failed"})),
    };
    if package.validate().is_err() {
        return (400, json!({"error":"validation_failed"}));
    }
    let mut state = load(home);
    if state
        .context_proposals
        .iter()
        .any(|item| item.package.package_id == package.package_id)
    {
        return (
            202,
            json!({"package_id":package.package_id,"state":"quarantined","deduplicated":true}),
        );
    }
    if state.context_proposals.len() >= MAX_CONTEXT_PROPOSALS {
        return (429, json!({"error":"context_quota"}));
    }
    let package_id = package.package_id.clone();
    state.context_proposals.push(ContextProposal {
        package,
        state: "quarantined".into(),
    });
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (
        202,
        json!({"package_id":package_id,"state":"quarantined","deduplicated":false}),
    )
}

pub(super) fn list_context(home: &Path) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    (
        200,
        json!({"items":load(home).context_proposals,"plaintext":false}),
    )
}

pub(super) fn hook_effect(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let effect: guard_contracts::AgentNetworkHookEffectV1 =
        match serde_json::from_value(body.clone()) {
            Ok(effect) => effect,
            Err(_) => return (400, json!({"error":"validation_failed"})),
        };
    let response = guard_hook_core::review_agent_network_effect(&effect);
    let status = if response.decision == "allow" {
        200
    } else {
        403
    };
    let effect_digest = effect_digest(&effect);
    if response.decision == "allow" {
        let mut state = load(home);
        if !state
            .hook_effects
            .iter()
            .any(|receipt| receipt.effect_digest == effect_digest)
        {
            state.hook_effects.push(HookEffectReceipt {
                effect_digest: effect_digest.clone(),
                state: "prepared".into(),
                created_at: now(),
            });
            if state.hook_effects.len() > MAX_HOOK_EFFECTS {
                let excess = state.hook_effects.len() - MAX_HOOK_EFFECTS;
                state.hook_effects.drain(..excess);
            }
            if let Err(error) = save(home, &state) {
                return (500, json!({"error":error}));
            }
        }
    }
    (
        status,
        json!({"schema_version":guard_contracts::AGENT_NETWORK_HOOK_SCHEMA_V1,"effect":effect,"effect_digest":effect_digest,"review":response}),
    )
}

pub(super) fn effect_digest(effect: &guard_contracts::AgentNetworkHookEffectV1) -> String {
    let bytes = serde_json::to_vec(effect).unwrap_or_default();
    let mut digest = Sha256::new();
    digest.update(b"hol-agent-network-hook-effect|v1|");
    digest.update(bytes);
    hex::encode(digest.finalize())
}

pub(super) fn hook_effect_action(home: &Path, effect_digest: &str, action: &str) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    if !is_digest(effect_digest) {
        return (400, json!({"error":"validation_failed"}));
    }
    let next_state = match action {
        "submit" => "submitted",
        "receive" => "received",
        _ => return (404, json!({"error":"not_found"})),
    };
    let mut state = load(home);
    if let Err(error) = transition_hook_effect(&mut state, effect_digest, next_state) {
        return error;
    }
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (
        200,
        json!({"effect_digest":effect_digest,"state":next_state,"plaintext":false}),
    )
}

fn transition_hook_effect(
    state: &mut State,
    effect_digest: &str,
    next_state: &str,
) -> Result<(), (u16, Value)> {
    let Some(receipt) = state
        .hook_effects
        .iter_mut()
        .find(|receipt| receipt.effect_digest == effect_digest)
    else {
        return Err((404, json!({"error":"not_found"})));
    };
    if !matches!(receipt.state.as_str(), "prepared" | "submitted")
        || (next_state == "submitted" && receipt.state != "prepared")
    {
        return Err((409, json!({"error":"hook_effect_state_conflict"})));
    }
    receipt.state = next_state.into();
    Ok(())
}

pub(super) fn work_request(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let request: guard_contracts::AgentNetworkWorkRequestV1 =
        match serde_json::from_value(body.clone()) {
            Ok(request) => request,
            Err(_) => return (400, json!({"error":"validation_failed"})),
        };
    if request.validate().is_err() {
        return (400, json!({"error":"validation_failed"}));
    }
    let mut state = load(home);
    if let Some(existing) = state
        .work
        .iter()
        .find(|item| item.request.work_id == request.work_id)
    {
        return (
            202,
            json!({
                "work_id": existing.request.work_id,
                "mode": existing.request.mode,
                "state": existing.state,
                "result_digest": existing.result_digest,
                "deduplicated": true,
                "execution": "ordinary_guard_approval_required",
                "plaintext": false,
            }),
        );
    }
    if state.work.len() >= 1000 {
        return (429, json!({"error":"work_quota"}));
    }
    let timestamp = now();
    state.work.push(WorkRecord {
        request: request.clone(),
        state: "awaiting_approval".into(),
        approval_digest: None,
        handoff_digest: None,
        result_digest: None,
        created_at: timestamp.clone(),
        updated_at: timestamp,
    });
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (
        202,
        json!({
            "work_id": request.work_id,
            "mode": request.mode,
            "state": "awaiting_approval",
            "deduplicated": false,
            "execution": "ordinary_guard_approval_required",
            "plaintext": false,
        }),
    )
}

pub(super) fn list_work(home: &Path) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let state = load(home);
    (
        200,
        json!({"items": state.work.iter().map(|item| json!({
            "work_id": item.request.work_id,
            "mode": item.request.mode,
            "state": item.state,
            "budget_units": item.request.budget_units,
            "deadline_at": item.request.deadline_at,
            "result_digest": item.result_digest,
            "created_at": item.created_at,
            "updated_at": item.updated_at,
        })).collect::<Vec<_>>(), "plaintext": false}),
    )
}

pub(super) fn work_action(home: &Path, work_id: &str, action: &str, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    if work_id.is_empty() || work_id.len() > 256 || !work_id.is_ascii() {
        return (400, json!({"error":"validation_failed"}));
    }
    let mut state = load(home);
    let Some(index) = state
        .work
        .iter()
        .position(|item| item.request.work_id == work_id)
    else {
        return (404, json!({"error":"not_found"}));
    };
    let (next, result_digest) = {
        let work = &mut state.work[index];
        let next = match action {
            "start" => {
                if work.state != "awaiting_approval" {
                    return (409, json!({"error":"work_state_conflict"}));
                }
                let approval = body
                    .get("approval_digest")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let handoff = body
                    .get("handoff_digest")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if !is_digest(approval) || !is_digest(handoff) {
                    return (400, json!({"error":"validation_failed"}));
                }
                work.approval_digest = Some(approval.into());
                work.handoff_digest = Some(handoff.into());
                "running"
            }
            "pause" if work.state == "running" => "paused",
            "stop" if matches!(work.state.as_str(), "running" | "paused") => "stopped",
            "cancel" if matches!(work.state.as_str(), "awaiting_approval" | "paused") => "canceled",
            "expire"
                if matches!(
                    work.state.as_str(),
                    "awaiting_approval" | "running" | "paused"
                ) =>
            {
                if chrono::DateTime::parse_from_rfc3339(&work.request.deadline_at)
                    .map(|deadline| deadline.with_timezone(&chrono::Utc) <= chrono::Utc::now())
                    .unwrap_or(false)
                {
                    "expired"
                } else {
                    return (409, json!({"error":"work_not_expired"}));
                }
            }
            "result" if work.state == "running" => {
                let handoff = body
                    .get("handoff_digest")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let result = body
                    .get("result_digest")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if work.handoff_digest.as_deref() != Some(handoff) || !is_digest(result) {
                    return (409, json!({"error":"work_handoff_conflict"}));
                }
                work.result_digest = Some(result.into());
                "completed"
            }
            _ => return (409, json!({"error":"work_state_conflict"})),
        };
        work.state = next.into();
        work.updated_at = now();
        (next, work.result_digest.clone())
    };
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (
        200,
        json!({"work_id":work_id,"state":next,"result_digest":result_digest,"plaintext":false}),
    )
}

fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn bounded_ascii(value: Option<&Value>, max: usize) -> Option<String> {
    let value = value?.as_str()?.trim();
    (!value.is_empty() && value.len() <= max && value.is_ascii()).then(|| value.to_owned())
}

fn audit_event(state: &mut State, action: &str, target: &str, outcome: &str) {
    let mut digest = Sha256::new();
    digest.update(b"hol-agent-network-audit-target|v1|");
    digest.update(target.as_bytes());
    let mut event = Sha256::new();
    event.update(action.as_bytes());
    event.update(target.as_bytes());
    event.update(outcome.as_bytes());
    event.update(state.audit.len().to_le_bytes());
    state.audit.push(AuditRecord {
        event_id: hex::encode(event.finalize()),
        action: action.to_owned(),
        target_digest: hex::encode(digest.finalize()),
        outcome: outcome.to_owned(),
        at: now(),
    });
    if state.audit.len() > MAX_AUDIT_RECORDS {
        let excess = state.audit.len() - MAX_AUDIT_RECORDS;
        state.audit.drain(..excess);
    }
}

/// Register a runtime using metadata only. The private runtime key and any
/// bearer material remain outside this local dashboard adapter.
pub(super) fn register_agent(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let Some(network_id) = bounded_ascii(body.get("network_id"), 256) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(agent_id) = bounded_ascii(body.get("agent_id"), 256) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(display_name) = bounded_ascii(body.get("display_name"), 120) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(provider) = bounded_ascii(body.get("provider"), 64) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(fingerprint_sha256) = bounded_ascii(body.get("fingerprint_sha256"), 64) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(capability_digest) = bounded_ascii(body.get("capability_digest"), 64) else {
        return (400, json!({"error":"validation_failed"}));
    };
    if !is_digest(&fingerprint_sha256) || !is_digest(&capability_digest) {
        return (400, json!({"error":"validation_failed"}));
    }
    let public_key = body
        .get("public_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| value.len() == 43 || value.len() == 44)
        .and_then(|value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(value)
                .ok()
        });
    if public_key.as_ref().is_none_or(|key| key.len() != 32) {
        return (400, json!({"error":"public_key_required"}));
    }
    let public_key = public_key.expect("checked above");
    let mut key_digest = Sha256::new();
    key_digest.update(&public_key);
    if hex::encode(key_digest.finalize()) != fingerprint_sha256 {
        return (400, json!({"error":"fingerprint_mismatch"}));
    }
    let mut state = load(home);
    if !state
        .networks
        .iter()
        .any(|network| network.network_id == network_id)
    {
        return (403, json!({"error":"network_membership_required"}));
    }
    if let Some(existing) = state.agents.iter().find(|agent| agent.agent_id == agent_id) {
        if existing.network_id != network_id {
            return (409, json!({"error":"agent_network_conflict"}));
        }
        return (
            202,
            json!({
                "agent_id": existing.agent_id,
                "network_id": existing.network_id,
                "state": existing.state,
                "deduplicated": true,
                "plaintext": false,
            }),
        );
    }
    if state.agents.len() >= 256 {
        return (429, json!({"error":"agent_quota"}));
    }
    let timestamp = now();
    state.agents.push(AgentRecord {
        agent_id: agent_id.clone(),
        network_id: network_id.clone(),
        display_name,
        provider,
        fingerprint_sha256,
        capability_digest,
        public_key: Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public_key)),
        state: "pending_pairing".into(),
        registered_at: timestamp.clone(),
        last_seen_at: timestamp,
    });
    audit_event(
        &mut state,
        "runtime_registered",
        &agent_id,
        "pending_pairing",
    );
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (
        201,
        json!({"agent_id":agent_id,"network_id":network_id,"state":"pending_pairing","deduplicated":false,"plaintext":false}),
    )
}

pub(super) fn list_agents(home: &Path) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let state = load(home);
    let items = state
        .agents
        .iter()
        .map(|agent| {
            json!({
                "agent_id": agent.agent_id,
                "network_id": agent.network_id,
                "display_name": agent.display_name,
                "provider": agent.provider,
                "fingerprint_prefix": agent.fingerprint_sha256.get(..12).unwrap_or_default(),
                "capability_state": if agent.state == "paired" { "verified" } else { "pending" },
                "state": agent.state,
                "registered_at": agent.registered_at,
                "last_seen_at": agent.last_seen_at,
            })
        })
        .collect::<Vec<_>>();
    (
        200,
        json!({"items":items,"plaintext":false,"recovery_required":state.recovery.required}),
    )
}

pub(super) fn review_agent(
    home: &Path,
    agent_id: &str,
    action: &str,
    body: &Value,
) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    if agent_id.is_empty() || agent_id.len() > 256 || !agent_id.is_ascii() {
        return (400, json!({"error":"validation_failed"}));
    }
    let next = match action {
        "approve" => "paired",
        "pause" => "paused",
        "revoke" => "revoked",
        _ => return (404, json!({"error":"not_found"})),
    };
    let mut state = load(home);
    {
        let Some(agent) = state
            .agents
            .iter_mut()
            .find(|agent| agent.agent_id == agent_id)
        else {
            return (404, json!({"error":"not_found"}));
        };
        if agent.state == "revoked" {
            return (409, json!({"error":"agent_state_conflict"}));
        }
        if next == "paired" {
            let Some(fingerprint) = bounded_ascii(body.get("fingerprint_sha256"), 64) else {
                return (400, json!({"error":"fingerprint_confirmation_required"}));
            };
            if fingerprint != agent.fingerprint_sha256 {
                return (409, json!({"error":"fingerprint_mismatch"}));
            }
        }
        agent.state = next.into();
        agent.last_seen_at = now();
    }
    audit_event(&mut state, "member_reviewed", agent_id, next);
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (
        200,
        json!({"agent_id":agent_id,"state":next,"plaintext":false}),
    )
}

pub(super) fn list_audit(home: &Path) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let state = load(home);
    (
        200,
        json!({"items":state.audit,"plaintext":false,"recovery_required":state.recovery.required}),
    )
}

pub(super) fn recovery(home: &Path, action: Option<&str>) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let mut state = load(home);
    if let Some(action) = action {
        if action != "acknowledge" {
            return (404, json!({"error":"not_found"}));
        }
        if state.recovery.required {
            state.recovery.required = false;
            state.recovery.acknowledged_at = Some(now());
            audit_event(&mut state, "recovery_acknowledged", "local-state", "ready");
            if let Err(error) = save(home, &state) {
                return (500, json!({"error":error}));
            }
        }
    }
    (
        200,
        json!({"required":state.recovery.required,"reason_code":state.recovery.reason_code,"acknowledged_at":state.recovery.acknowledged_at,"action":"verify_local_state","plaintext":false}),
    )
}

/// Admit, reject, or report a quarantined CIGAR context package. The package
/// remains opaque here. Only its id, state, and optional local reason are
/// persisted, so a hook can recover after a restart without exposing context
/// plaintext to the broker or to the dashboard transport.
pub(super) fn context_action(
    home: &Path,
    package_id: &str,
    action: &str,
    body: &Value,
) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    if package_id.is_empty() || package_id.len() > 256 || !package_id.is_ascii() {
        return (400, json!({"error":"validation_failed"}));
    }
    let next_state = match action {
        "admit" => "admitted",
        "reject" => "rejected",
        "report" => "reported",
        _ => return (404, json!({"error":"not_found"})),
    };
    let reason = body
        .get("reason")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| value.chars().take(256).collect::<String>());
    let mut state = load(home);
    if let Err(error) = transition_context(&mut state, package_id, next_state) {
        return error;
    }
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (
        200,
        json!({"package_id":package_id,"state":next_state,"reason":reason}),
    )
}

fn transition_context(
    state: &mut State,
    package_id: &str,
    next_state: &str,
) -> Result<(), (u16, Value)> {
    let Some(proposal) = state
        .context_proposals
        .iter_mut()
        .find(|item| item.package.package_id == package_id)
    else {
        return Err((404, json!({"error":"not_found"})));
    };
    if proposal.state != "quarantined" {
        return Err((409, json!({"error":"context_state_conflict"})));
    }
    if next_state == "admitted"
        && chrono::DateTime::parse_from_rfc3339(&proposal.package.expires_at)
            .map(|expires| expires.with_timezone(&chrono::Utc) <= chrono::Utc::now())
            .unwrap_or(true)
    {
        return Err((409, json!({"error":"context_expired"})));
    }
    proposal.state = next_state.into();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    #[test]
    fn state_is_encrypted_at_rest() {
        let dir = tempdir().unwrap();
        let state = fresh();
        save(dir.path(), &state).unwrap();
        let bytes =
            std::fs::read(dir.path().join("secrets/agent_network_local_state_v1.enc")).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains(&state.device_secret));
        assert_eq!(load(dir.path()).device_key_id, state.device_key_id);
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
            .expect("restore group from saved Network state");
        assert!(group.encrypt(b"test message").is_ok());
        assert_eq!(response["network_id"], network.network_id);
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
        let envelope = |message_id: &str, idempotency_key: &str, epoch: u64| {
            AgentNetworkCiphertextEnvelopeV1 {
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
            }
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
}
