use super::delivery::{audit_event, bounded_ascii, is_digest};
use super::*;

const PROVISIONED_CAPABILITY_FILE: &str = "agent-network-alpha-capability.json";
// Leave room to encode the assertion as base64url under the Broker's
// 16 KiB capability header limit.
const MAX_CAPABILITY_BYTES: usize = 12 * 1024;

pub(crate) fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}
pub(crate) fn fresh() -> State {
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
        context_receipts: Vec::new(),
        replay: Vec::new(),
        epochs: Vec::new(),
        hook_effects: Vec::new(),
        work: Vec::new(),
        agents: Vec::new(),
        audit: Vec::new(),
        recovery: RecoveryState::default(),
        #[cfg(feature = "agent_network_mls")]
        mls_member_snapshot: None,
        #[cfg(feature = "agent_network_mls")]
        mls_send_windows: Default::default(),
        #[cfg(feature = "agent_network_mls")]
        membership_outbox: Vec::new(),
        #[cfg(feature = "agent_network_mls")]
        membership_runtimes: Vec::new(),
        #[cfg(feature = "agent_network_mls")]
        mls_invite_receipts: Vec::new(),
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
pub(crate) fn load(home: &Path) -> State {
    let mut store = crate::encrypted_secret_store::EncryptedFileSecretStore::new(home);
    let state_file_exists = store.path_for(SECRET_ID).exists();
    let Some(value) = store.get_secret(SECRET_ID) else {
        return if state_file_exists {
            recovery_state("local_state_unreadable")
        } else {
            fresh()
        };
    };
    let value = Zeroizing::new(value);
    serde_json::from_str(value.as_str())
        .ok()
        .filter(|state: &State| {
            state.schema_version == SCHEMA
                && state.networks.len() <= MAX_NETWORKS
                && state.pending.len() <= MAX_PENDING_ENVELOPES
                && state.context_proposals.len() <= MAX_CONTEXT_PROPOSALS
                && state.context_receipts.len() <= MAX_CONTEXT_RECEIPTS
                && state.replay.len() <= MAX_REPLAY_RECORDS
                && state.epochs.len() <= MAX_NETWORKS
                && state.hook_effects.len() <= MAX_HOOK_EFFECTS
                && state.work.len() <= 1000
                && state.agents.len() <= 256
                && state.audit.len() <= MAX_AUDIT_RECORDS
        })
        .unwrap_or_else(|| recovery_state("local_state_invalid"))
}
pub(crate) fn save(home: &Path, state: &State) -> Result<(), &'static str> {
    if state.recovery.required {
        return Err("network_recovery_required");
    }
    let encoded =
        Zeroizing::new(serde_json::to_string(state).map_err(|_| "network_state_encode_failed")?);
    let mut store = crate::encrypted_secret_store::EncryptedFileSecretStore::new(home);
    store
        .set_secret(SECRET_ID, &encoded)
        .map_err(|_| "network_state_write_failed")
}
pub(crate) fn gate(home: &Path) -> Result<(), (u16, Value)> {
    if !crate::guard_config_load::network_alpha_eligible() {
        return Err((404, json!({"error":"not_found"})));
    }
    if !crate::guard_config_load::agent_networks_enabled(home) {
        return Err((403, json!({"error":"feature_disabled"})));
    }
    Ok(())
}

/// Return the release-signed capability provisioned for this alpha artifact.
/// The runtime never manufactures a release assertion or private signing key.
pub(crate) fn capability(home: &Path) -> (u16, Value) {
    if !crate::guard_config_load::network_alpha_eligible()
        || !crate::guard_config_load::agent_networks_enabled(home)
    {
        // Capability discovery is intentionally indistinguishable from an
        // unknown route until the alpha artifact and opt-in are both active.
        return (404, json!({"error":"not_found"}));
    }
    let capability = match read_provisioned_capability(home) {
        Ok(value) => value,
        Err(code) => return (503, json!({"error":code})),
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

fn read_provisioned_capability(
    home: &Path,
) -> Result<guard_contracts::AgentNetworkAlphaCapabilityV1, &'static str> {
    const INVALID: &str = "alpha_capability_invalid";
    match std::env::var("HOL_GUARD_AGENT_NETWORK_CAPABILITY") {
        Ok(encoded) => return parse_provisioned_capability(encoded.as_bytes()),
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => return Err(INVALID),
    }
    read_capability_file(&home.join(PROVISIONED_CAPABILITY_FILE))
}

fn read_capability_file(
    path: &Path,
) -> Result<guard_contracts::AgentNetworkAlphaCapabilityV1, &'static str> {
    let input =
        guard_secure_fs::read_stable(path, MAX_CAPABILITY_BYTES, false).map_err(|error| {
            if matches!(error, guard_secure_fs::SecureReadError::ReadFailed)
                && std::fs::symlink_metadata(path)
                    .is_err_and(|cause| cause.kind() == std::io::ErrorKind::NotFound)
            {
                "alpha_capability_unavailable"
            } else {
                "alpha_capability_invalid"
            }
        })?;
    parse_provisioned_capability(&input.bytes)
}

fn parse_provisioned_capability(
    encoded: &[u8],
) -> Result<guard_contracts::AgentNetworkAlphaCapabilityV1, &'static str> {
    const INVALID: &str = "alpha_capability_invalid";
    if encoded.len() > MAX_CAPABILITY_BYTES {
        return Err(INVALID);
    }
    serde_json::from_slice(encoded).map_err(|_| INVALID)
}

#[cfg(test)]
mod capability_file_tests {
    use super::*;

    #[test]
    fn reads_a_bounded_release_assertion_from_guard_home() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(PROVISIONED_CAPABILITY_FILE);
        assert_eq!(
            read_capability_file(&path),
            Err("alpha_capability_unavailable")
        );
        let encoded = json!({
            "schema_version": "network-alpha-capability/v1",
            "build_identity": "0".repeat(40),
            "package_version": "3.63.0a1",
            "release_channel": "alpha",
            "artifact_reference": format!("sha256:{}", "a".repeat(64)),
            "runtime_public_key": "A".repeat(43),
            "protocol_version": "hol-agent-network/1",
            "issued_at": "2026-11-30T00:00:00Z",
            "expires_at": "2026-12-01T00:00:00Z",
            "revocation_reference": "test",
            "signing_key_id": "test",
            "signature": "A".repeat(86)
        });
        std::fs::write(&path, encoded.to_string()).unwrap();
        assert_eq!(
            read_capability_file(&path).unwrap().build_identity,
            "0".repeat(40)
        );
        std::fs::write(&path, " ".repeat(MAX_CAPABILITY_BYTES + 1)).unwrap();
        assert_eq!(read_capability_file(&path), Err("alpha_capability_invalid"));
        std::fs::write(&path, b"{").unwrap();
        assert_eq!(read_capability_file(&path), Err("alpha_capability_invalid"));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_symlink_even_when_the_target_is_missing() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(PROVISIONED_CAPABILITY_FILE);
        std::os::unix::fs::symlink(home.path().join("missing"), &path).unwrap();
        assert_eq!(read_capability_file(&path), Err("alpha_capability_invalid"));
    }
}
pub(crate) fn create(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    create_enabled(home, body)
}

pub(crate) fn create_enabled(home: &Path, body: &Value) -> (u16, Value) {
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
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
    let (_, invite) = make_invite(&state.device_secret, &id, name, &owner_public_key);
    let owner_fingerprint_sha256 = invite_public_key_fingerprint(&owner_public_key);
    #[cfg(feature = "agent_network_mls")]
    let (mls_snapshot, mls_epoch) = {
        use crate::agent_network_mls::LocalMlsMember;
        let Ok((snapshot, epoch)) = LocalMlsMember::new(state.device_key_id.as_bytes())
            .and_then(|member| member.create_group(id.as_bytes()))
            .and_then(|group| {
                let epoch = group.current_epoch();
                group.snapshot().map(|snapshot| (snapshot, epoch))
            })
        else {
            return (500, json!({"error":"network_group_create_failed"}));
        };
        (
            Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(snapshot.as_slice())),
            Some(epoch),
        )
    };
    #[cfg(not(feature = "agent_network_mls"))]
    let mls_epoch: Option<u64> = None;
    #[cfg(feature = "agent_network_mls")]
    if let Some(epoch) = mls_epoch {
        super::mls_lifecycle::reset_send_window(&mut state, &id, epoch);
    }
    state.networks.push(Network {
        network_id: id.clone(),
        display_name: name.into(),
        created_at: now(),
        owner_public_key: Some(owner_public_key.clone()),
        owner_fingerprint_sha256: Some(owner_fingerprint_sha256.clone()),
        #[cfg(feature = "agent_network_mls")]
        mls_snapshot,
        #[cfg(feature = "agent_network_mls")]
        mls_removal_receipts: Vec::new(),
        #[cfg(feature = "agent_network_mls")]
        mls_add_updates: Vec::new(),
        #[cfg(feature = "agent_network_mls")]
        mls_received_updates: Vec::new(),
        #[cfg(feature = "agent_network_mls")]
        membership_routing: None,
    });
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    let mut fingerprint = Sha256::new();
    fingerprint.update(state.device_key_id.as_bytes());
    (
        201,
        json!({
            "network_id": id,
            "device_key_id": state.device_key_id,
            "device_fingerprint": hex::encode(fingerprint.finalize()),
            "mls_epoch": mls_epoch,
            "join_uri": "hol-guard-desktop://networks/join",
            "invite": invite
        }),
    )
}

pub(crate) fn make_invite(
    device_secret: &str,
    network_id: &str,
    display_name: &str,
    owner_public_key: &str,
) -> (String, Value) {
    let invite_id = format!(
        "invite-{}",
        hex::encode(crate::encrypted_secret_store::random_bytes(16))
    );
    let expires_at = (chrono::Utc::now() + chrono::Duration::minutes(10))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let signature = invite_signature(
        device_secret,
        network_id,
        display_name,
        &invite_id,
        &expires_at,
    );
    let invite = json!({
        "network_id": network_id,
        "display_name": display_name,
        "invite_id": invite_id,
        "expires_at": expires_at,
        "owner_public_key": owner_public_key,
        "owner_fingerprint_sha256": invite_public_key_fingerprint(owner_public_key),
        "signature": signature,
    });
    (invite_id, invite)
}

pub(crate) fn join(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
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
    let Some(signature) = bounded_ascii(body.get("signature"), 128) else {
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
    #[cfg(feature = "agent_network_mls")]
    let mls_welcome = bounded_ascii(body.get("mls_welcome"), 128 * 1024).and_then(|value| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(value)
            .ok()
    });
    #[cfg(feature = "agent_network_mls")]
    let mls_ratchet_tree =
        bounded_ascii(body.get("mls_ratchet_tree"), 128 * 1024).and_then(|value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(value)
                .ok()
        });
    #[cfg(feature = "agent_network_mls")]
    let (Some(mls_welcome), Some(mls_ratchet_tree)) = (mls_welcome, mls_ratchet_tree) else {
        return (400, json!({"error":"network_mls_welcome_required"}));
    };
    #[cfg(feature = "agent_network_mls")]
    let Some(mls_material_signature) = bounded_ascii(body.get("mls_material_signature"), 128)
        .and_then(|value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(value)
                .ok()
        })
    else {
        return (
            400,
            json!({"error":"network_mls_material_signature_required"}),
        );
    };
    state.networks.push(Network {
        network_id: network_id.clone(),
        display_name,
        created_at: now(),
        owner_public_key: Some(owner_public_key),
        owner_fingerprint_sha256: Some(owner_fingerprint_sha256),
        #[cfg(feature = "agent_network_mls")]
        mls_snapshot: None,
        #[cfg(feature = "agent_network_mls")]
        mls_removal_receipts: Vec::new(),
        #[cfg(feature = "agent_network_mls")]
        mls_add_updates: Vec::new(),
        #[cfg(feature = "agent_network_mls")]
        mls_received_updates: Vec::new(),
        #[cfg(feature = "agent_network_mls")]
        membership_routing: None,
    });
    #[cfg(feature = "agent_network_mls")]
    if let Err(answer) = crate::agent_network_local::join_material(
        &mut state,
        &network_id,
        &invite_id,
        &mls_welcome,
        &mls_ratchet_tree,
        &mls_material_signature,
    ) {
        return answer;
    }
    audit_event(&mut state, "network_joined", &invite_id, "joined");
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (
        201,
        json!({"network_id":network_id,"invite_id":invite_id,"state":"joined","deduplicated":false,"plaintext":false}),
    )
}

pub(crate) fn invite_signing_bytes(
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

pub(crate) fn invite_key_pair(device_secret: &str) -> Option<Ed25519KeyPair> {
    let seed = hex::decode(device_secret).ok()?;
    Ed25519KeyPair::from_seed_unchecked(&seed).ok()
}

pub(crate) fn invite_public_key(device_secret: &str) -> Option<String> {
    Some(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(invite_key_pair(device_secret)?.public_key().as_ref()),
    )
}

pub(crate) fn invite_public_key_fingerprint(owner_public_key: &str) -> String {
    let mut digest = Sha256::new();
    if let Ok(public_key) =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(owner_public_key)
    {
        digest.update(public_key);
    }
    hex::encode(digest.finalize())
}

pub(crate) fn invite_signature(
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
