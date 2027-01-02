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
use std::sync::Mutex;
#[cfg(feature = "agent_network_mls")]
use zeroize::Zeroize;
use zeroize::Zeroizing;

const SECRET_ID: &str = "agent_network/local_state_v1";
const SCHEMA: &str = "guard-agent-network-local-state/v1";
const MAX_NETWORKS: usize = 64;
const MAX_PENDING_ENVELOPES: usize = 1000;
const MAX_CONTEXT_PROPOSALS: usize = 1000;
const MAX_CONTEXT_RECEIPTS: usize = 1024;
const MAX_REPLAY_RECORDS: usize = 4096;
const MAX_HOOK_EFFECTS: usize = 4096;
const MAX_AUDIT_RECORDS: usize = 4096;
#[cfg(feature = "agent_network_mls")]
const MAX_NETWORK_INVITE_RECEIPTS: usize = 32;

pub(crate) static NETWORK_STATE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
    #[serde(skip)]
    revision: std::cell::Cell<journal::Revision>,
    schema_version: String,
    device_key_id: String,
    device_secret: String,
    networks: Vec<Network>,
    pending: Vec<AgentNetworkCiphertextEnvelopeV1>,
    #[serde(default)]
    context_proposals: Vec<ContextProposal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    context_receipts: Vec<RetiredContextReceipt>,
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
    #[cfg(feature = "agent_network_mls")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    enrollments: Vec<broker::intent::Intent>,
    #[serde(default)]
    audit: Vec<AuditRecord>,
    #[serde(default)]
    recovery: RecoveryState,
    #[cfg(feature = "agent_network_mls")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mls_member_snapshot: Option<String>,
    #[cfg(feature = "agent_network_mls")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inbox_offer: Option<(String, i64, String)>,
    #[cfg(feature = "agent_network_mls")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inbox_endpoint: Option<broker::inbox_setup::Endpoint>,
    #[cfg(feature = "agent_network_mls")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    membership_outbox: Vec<broker::membership_outbox::PendingMembership>,
    #[cfg(feature = "agent_network_mls")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    membership_runtimes: Vec<String>,
    #[cfg(feature = "agent_network_mls")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    context_dispatches: Vec<broker::context_dispatch::ContextDispatch>,
    #[cfg(feature = "agent_network_mls")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mls_invite_receipts: Vec<MlsInviteReceipt>,
    #[cfg(feature = "agent_network_mls")]
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    mls_send_windows: std::collections::BTreeMap<String, MlsSendWindow>,
}

#[cfg(feature = "agent_network_mls")]
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MlsSendWindow {
    epoch: u64,
    prepared: u16,
}

#[cfg(feature = "agent_network_mls")]
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MlsInviteReceipt {
    request_digest: String,
    expires_at: String,
    #[serde(default)]
    network_id: String,
    #[serde(default)]
    recipient_key_id: Vec<u8>,
    response: Option<Value>,
}

#[cfg(feature = "agent_network_mls")]
impl Drop for State {
    fn drop(&mut self) {
        self.mls_member_snapshot.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextProposal {
    package: AgentNetworkContextPackageV1,
    state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verified_source: Option<VerifiedContextSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    content_key: Option<ContextContentKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cigar_scope_id: Option<String>,
    #[serde(default)]
    cigar_source_installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay_receipt: Option<ContextRelayReceipt>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextRelayReceipt {
    runtime_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    same_owner_sender: Option<String>,
    message_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    received_epoch: Option<u64>,
    #[serde(default)]
    expires_at: String,
    #[serde(default)]
    last_attempt_sequence: u64,
    displayed: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
struct ContextContentKey(String);

impl std::fmt::Debug for ContextContentKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ContextContentKey")
    }
}

impl Drop for ContextContentKey {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifiedContextSource {
    network_id: String,
    sender_key_id: String,
    ciphertext_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay_envelope_digest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetiredContextReceipt {
    source: VerifiedContextSource,
    package_id: String,
    state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cigar_scope_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay_receipt: Option<ContextRelayReceipt>,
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
    #[cfg(feature = "agent_network_mls")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mls_removal_receipts: Vec<MlsRemovalReceipt>,
    #[cfg(feature = "agent_network_mls")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mls_add_updates: Vec<MlsMembershipUpdate>,
    #[cfg(feature = "agent_network_mls")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mls_received_updates: Vec<MlsReceivedUpdate>,
    #[cfg(feature = "agent_network_mls")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    membership_routing: Option<broker::membership_outbox::MembershipRouting>,
}

#[cfg(feature = "agent_network_mls")]
impl Drop for Network {
    fn drop(&mut self) {
        self.mls_snapshot.zeroize();
    }
}

#[cfg(feature = "agent_network_mls")]
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MlsRemovalReceipt {
    pub(crate) request_id: String,
    pub(crate) member_index: u32,
    pub(crate) epoch: u64,
    pub(crate) committed_epoch: u64,
    pub(crate) commit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) relay_queued: Option<bool>,
}

#[cfg(feature = "agent_network_mls")]
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MlsMembershipUpdate {
    network_id: String,
    commit: String,
    mls_commit_signature: String,
    mls_epoch: u64,
}

#[cfg(feature = "agent_network_mls")]
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MlsReceivedUpdate {
    commit_sha256: String,
    epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayRecord {
    network_id: String,
    message_id: String,
    idempotency_key: String,
    epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    envelope_sha256: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    origin: Option<work::Origin>,
    state: String,
    approval_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    approved_effect: Option<String>,
    handoff_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dispatch_key: Option<guard_swarm::LaunchKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    executor: Option<work::Executor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    control: Option<work::Control>,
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

mod agents;
#[cfg(feature = "agent_network_mls")]
mod broker;
#[cfg(feature = "agent_network_mls")]
pub(crate) mod round_inbox;
#[cfg(feature = "agent_network_mls")]
pub(crate) use broker::inbox_setup;
mod context;
#[cfg(feature = "agent_network_mls")]
mod context_documents;
#[cfg(feature = "agent_network_mls")]
mod context_workspace;
mod core;
mod delivery;
mod journal;
#[cfg(feature = "agent_network_mls")]
mod mls_lifecycle;
#[cfg(all(test, feature = "agent_network_mls"))]
pub(crate) use mls_lifecycle::deliver_test_document;
mod network_status;
mod release_capability;
#[cfg(feature = "agent_network_mls")]
mod resident_read;
mod work;

pub(crate) use agents::{
    context_action, list_agents, list_audit, recovery, register_agent, review_agent,
};
#[cfg(feature = "agent_network_mls")]
pub(crate) fn draft_scope(home: &Path, network: &str, device: &str) -> Option<String> {
    core::gate(home).ok()?;
    let state = core::load(home);
    if network_status::device_reference(&state, network).as_deref() != Some(device) {
        return None;
    }
    let group = mls_lifecycle::restore_group(&state, network).ok()?;
    group.require_active().ok()?;
    let owner = broker::draft_owner(home)?;
    let epoch = network_epoch(home).ok()?;
    let membership = state.networks.iter().find(|n| n.network_id == network)?;
    let scope = json!([network, device, owner, epoch, membership.created_at]);
    Some(format!(
        "cluster_round_v1_{:x}",
        Sha256::new()
            .chain_update(b"cluster-draft\0")
            .chain_update(scope.to_string())
            .finalize()
    ))
}

#[cfg(feature = "agent_network_mls")]
pub(crate) fn local_app_ids(
    home: &Path,
    network: &str,
    device: &str,
    apps: &[&str],
) -> Option<Vec<String>> {
    core::gate(home).ok()?;
    if apps.is_empty() || apps.contains(&"dashboard") {
        return None;
    }
    let state = core::load(home);
    if network_status::device_reference(&state, network).as_deref() != Some(device)
        || !mls_lifecycle::active_member(&state, network)
    {
        return None;
    }
    apps.iter()
        .map(|app| {
            state
                .agents
                .iter()
                .find(|a| a.network_id == network && a.state == "local" && a.provider == *app)
                .map(|a| a.agent_id.clone())
        })
        .collect()
}
#[cfg(feature = "agent_network_mls")]
pub(crate) use broker::context_dispatch::{approve_context_envelope, dispatch_context};
#[cfg(feature = "agent_network_mls")]
pub(crate) use broker::membership_outbox::setup_messaging;
#[cfg(not(feature = "agent_network_mls"))]
pub(crate) fn setup_messaging(_home: &Path, _body: &Value) -> (u16, Value) {
    (404, json!({"error":"not_found"}))
}
#[cfg(feature = "agent_network_mls")]
pub(crate) use broker::{
    broker_intent, broker_membership_configure, broker_membership_flush, broker_membership_poll,
    broker_membership_queue, broker_pair, broker_quote, broker_register,
    broker_registration_status, clear_owner_access, kick_membership_relay, network_epoch,
    preview_invite,
};
pub(crate) use context::{list_context, propose_context};
#[cfg(feature = "agent_network_mls")]
pub(crate) use context_workspace::{admit_verified_context, reviewed_workspace_sources};
#[cfg(feature = "agent_network_mls")]
pub(crate) use core::gate as require_networks;
pub(crate) use core::{create, join};
pub(crate) use delivery::{admit, effect_digest, hook_effect, hook_effect_action, list};
#[cfg(feature = "agent_network_mls")]
pub(crate) use mls_lifecycle::{
    add_member, apply_commit, decrypt_message, encrypt, join_material, key_package,
    membership_updates, remove_member, rotate_application_epoch,
};
pub(crate) use network_status::status;
pub(crate) use release_capability::capability;
#[cfg(feature = "agent_network_mls")]
pub(crate) use work::{host as network_host, sync_work};
pub(crate) use work::{list_work, work_action, work_request};

#[cfg(not(feature = "agent_network_mls"))]
pub(crate) fn broker_pair(_home: &Path, _body: &Value) -> (u16, Value) {
    (404, json!({"error":"not_found"}))
}
#[cfg(not(feature = "agent_network_mls"))]
pub(crate) fn broker_intent(_home: &Path, _body: &Value) -> (u16, Value) {
    (404, json!({"error":"not_found"}))
}
#[cfg(not(feature = "agent_network_mls"))]
pub(crate) fn broker_quote(_home: &Path, _body: &Value) -> (u16, Value) {
    (404, json!({"error":"not_found"}))
}
#[cfg(not(feature = "agent_network_mls"))]
pub(crate) fn broker_register(_home: &Path, _body: &Value) -> (u16, Value) {
    (404, json!({"error":"not_found"}))
}
#[cfg(not(feature = "agent_network_mls"))]
pub(crate) fn broker_registration_status(_home: &Path, _body: &Value) -> (u16, Value) {
    (404, json!({"error":"not_found"}))
}
#[cfg(not(feature = "agent_network_mls"))]
pub(crate) fn broker_membership_poll(_home: &Path, _body: &Value) -> (u16, Value) {
    (404, json!({"error":"not_found"}))
}
#[cfg(not(feature = "agent_network_mls"))]
pub(crate) fn broker_membership_flush(_home: &Path, _body: &Value) -> (u16, Value) {
    (404, json!({"error":"not_found"}))
}
#[cfg(not(feature = "agent_network_mls"))]
pub(crate) fn broker_membership_queue(_home: &Path, _body: &Value) -> (u16, Value) {
    (404, json!({"error":"not_found"}))
}
#[cfg(not(feature = "agent_network_mls"))]
pub(crate) fn broker_membership_configure(_home: &Path, _body: &Value) -> (u16, Value) {
    (404, json!({"error":"not_found"}))
}
#[cfg(not(feature = "agent_network_mls"))]
pub(crate) fn preview_invite(_home: &Path, _body: &Value) -> (u16, Value) {
    (404, json!({"error":"not_found"}))
}
#[cfg(not(feature = "agent_network_mls"))]
pub(crate) fn key_package(_home: &Path) -> (u16, Value) {
    (404, json!({"error":"not_found"}))
}
#[cfg(not(feature = "agent_network_mls"))]
pub(crate) fn add_member(_home: &Path, _body: &Value) -> (u16, Value) {
    (404, json!({"error":"not_found"}))
}
#[cfg(not(feature = "agent_network_mls"))]
pub(crate) fn remove_member(_home: &Path, _body: &Value) -> (u16, Value) {
    (404, json!({"error":"not_found"}))
}
#[cfg(not(feature = "agent_network_mls"))]
pub(crate) fn membership_updates(_home: &Path, _network_id: &str, _devices: bool) -> (u16, Value) {
    (404, json!({"error":"not_found"}))
}
#[cfg(not(feature = "agent_network_mls"))]
pub(crate) fn apply_commit(_home: &Path, _body: &Value) -> (u16, Value) {
    (404, json!({"error":"not_found"}))
}
#[cfg(not(feature = "agent_network_mls"))]
pub(crate) fn rotate_application_epoch(_home: &Path, _body: &Value) -> (u16, Value) {
    (404, json!({"error":"not_found"}))
}
#[cfg(not(feature = "agent_network_mls"))]
pub(crate) fn encrypt(_home: &Path, _body: &Value) -> (u16, Value) {
    (404, json!({"error":"not_found"}))
}
#[cfg(not(feature = "agent_network_mls"))]
pub(crate) fn decrypt_message(_home: &Path, _body: &Value) -> (u16, Value) {
    (404, json!({"error":"not_found"}))
}

#[cfg(test)]
mod tests;
