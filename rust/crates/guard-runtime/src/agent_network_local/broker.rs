use super::*;
use super::{core::gate, delivery::bounded_ascii};
use crate::cloud_bundle_fetch::SyncError;
use crate::encrypted_secret_store::EncryptedFileSecretStore;
use guard_command::agent_network_transport::enrollment::OwnerAuthorization;
use guard_command::agent_network_transport::{self, is_uuid, BrokerOperation, BrokerResponse};
use inbox_setup::brokered;
use zeroize::Zeroize;

pub(super) mod context_dispatch;
mod enrollment;
pub(crate) mod inbox_setup;
pub(super) mod intent;
mod link;
pub(super) mod profiles;
pub(crate) use intent::broker_intent;
use intent::Intent;
use owner_access::{Action, Owner};
mod owner_access;
pub(crate) use owner_access::{clear_owner_access, draft_owner, network_epoch};
mod membership;
pub(crate) use membership::{broker_membership_poll, preview_invite};
pub(super) mod membership_outbox;
pub(crate) use membership_outbox::{
    broker_membership_configure, broker_membership_flush, broker_membership_queue,
};
mod relay_worker;
pub(crate) use relay_worker::kick_membership_relay;

type Reply = Result<Value, (u16, Value)>;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PairedGrant {
    grant_id: String,
    runtime_id: String,
    token: String,
    scopes: Vec<String>,
    expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay_uaid: Option<String>,
}

impl Drop for PairedGrant {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

fn valid_bearer(value: &str, prefix: &str, size: usize) -> bool {
    value.strip_prefix(prefix).is_some_and(|value| {
        value.len() == size
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}

fn not_expired(value: &str) -> bool {
    chrono::DateTime::parse_from_rfc3339(value)
        .is_ok_and(|expires| expires.with_timezone(&chrono::Utc) > chrono::Utc::now())
}

impl PairedGrant {
    fn validate(&self) -> bool {
        is_uuid(&self.grant_id)
            && is_uuid(&self.runtime_id)
            && valid_bearer(&self.token, "hol_agt_", 43)
            && self.scopes == ["network:relay"]
            && not_expired(&self.expires_at)
            && self
                .relay_uaid
                .as_deref()
                .is_none_or(membership_outbox::valid_recipient_uaid)
    }
}

fn exchange(
    home: &Path,
    operation: BrokerOperation<'_>,
    body: &Value,
) -> Result<Zeroizing<Vec<u8>>, (u16, Value)> {
    let kind = match operation {
        BrokerOperation::MembershipInbox { .. }
        | BrokerOperation::ContextInbox { .. }
        | BrokerOperation::SendCiphertext { .. }
        | BrokerOperation::MembershipReceipt { .. }
        | BrokerOperation::ContextReceipt { .. }
        | BrokerOperation::Acknowledge { .. }
        | BrokerOperation::ContextDisplayed { .. } => ExchangeKind::Relay,
        BrokerOperation::Quote { .. }
        | BrokerOperation::Register { .. }
        | BrokerOperation::RegistrationStatus { .. }
        | BrokerOperation::StartPairing { .. }
        | BrokerOperation::RecipientInbox { .. }
        | BrokerOperation::Pair => ExchangeKind::Enrollment,
    };
    send_exchange(home, prepare_exchange(home, kind)?, operation, body)
}

enum ExchangeKind {
    Enrollment,
    Relay,
}

struct PreparedExchange {
    generation: u64,
    encoded: String,
    relay_binding: Option<owner_access::Binding>,
}

fn prepare_exchange(home: &Path, kind: ExchangeKind) -> Result<PreparedExchange, (u16, Value)> {
    let generation = owner_access::generation(home)?;
    let (assertion, relay_binding) = match kind {
        ExchangeKind::Enrollment => (owner_access::broker_capability(home)?, None),
        ExchangeKind::Relay => owner_access::relay_capability(home)?,
    };
    owner_access::check_generation(home, generation)?;
    gate(home)?;
    Ok(PreparedExchange {
        generation,
        encoded: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(assertion.to_string()),
        relay_binding,
    })
}

fn send_exchange(
    home: &Path,
    prepared: PreparedExchange,
    operation: BrokerOperation<'_>,
    body: &Value,
) -> Result<Zeroizing<Vec<u8>>, (u16, Value)> {
    let PreparedExchange {
        generation,
        encoded,
        relay_binding,
    } = prepared;
    let body = Zeroizing::new(body.to_string());
    let response = brokered(|| {
        // The in-process egress scope replays the recorded answer without a
        // second network call. It enforces the managed network policy.
        let answer =
            agent_network_transport::request(operation, &encoded, body.as_bytes().to_vec());
        if guard_command::egress_broker::needs_pending() {
            Err(SyncError::Pending)
        } else {
            Ok(answer)
        }
    });
    match response {
        Ok(BrokerResponse::Accepted(body)) => {
            let bytes = Zeroizing::new(body);
            owner_access::check_generation(home, generation)?;
            gate(home)?;
            owner_access::verify_relay_binding(home, relay_binding)?;
            Ok(bytes)
        }
        Ok(BrokerResponse::Refused(401 | 403)) => {
            Err((403, json!({"error":"broker_authorization_failed"})))
        }
        Ok(BrokerResponse::Refused(404))
            if matches!(
                operation,
                BrokerOperation::MembershipReceipt { .. } | BrokerOperation::ContextReceipt { .. }
            ) =>
        {
            Err((404, json!({"error":"broker_ciphertext_receipt_not_found"})))
        }
        Ok(BrokerResponse::Refused(404)) => {
            Err((503, json!({"error":"broker_network_unavailable"})))
        }
        Ok(BrokerResponse::Refused(409))
            if matches!(
                operation,
                BrokerOperation::StartPairing { .. } | BrokerOperation::RecipientInbox { .. }
            ) =>
        {
            Err((409, json!({"error":"network_selection_changed"})))
        }
        Ok(BrokerResponse::Refused(409))
            if matches!(operation, BrokerOperation::Register { .. }) =>
        {
            Err((409, json!({"error":"broker_enrollment_conflict"})))
        }
        Ok(BrokerResponse::Refused(429)) => Err((429, json!({"error":"broker_rate_limited"}))),
        _ => Err((503, json!({"error":"broker_unavailable"}))),
    }
}

fn pair(home: &Path, body: &Value) -> Reply {
    gate(home)?;
    exact(body, &["pairing_code"])?;
    let Some(code) = bounded_ascii(body.get("pairing_code"), 128).map(Zeroizing::new) else {
        return Err((400, json!({"error":"pairing_code_required"})));
    };
    complete_pairing(home, &code, None)
}

enum PairTarget<'a> {
    Enrollment(&'a Intent),
    Join(&'a str),
    Device {
        network: &'a str,
        reference: &'a str,
    },
}

fn complete_pairing(
    home: &Path,
    code: &str,
    expected_pair: Option<(&str, &str, &Owner, PairTarget<'_>)>,
) -> Reply {
    if !valid_bearer(code, "hol_pair_", 32) {
        return Err((400, json!({"error":"pairing_code_invalid"})));
    }
    let generation = owner_access::generation(home)?;
    let mut store = EncryptedFileSecretStore::new(home);
    {
        let _state_lock = NETWORK_STATE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        relay_worker::check_membership_capacity(home)?;
        store
            .ensure_ready()
            .map_err(|_| (500, json!({"error":"network_state_write_failed"})))?;
    }
    let raw = exchange(home, BrokerOperation::Pair, &json!({"pairingCode": code}))?;
    let grant: PairedGrant = serde_json::from_slice(&raw)
        .ok()
        .filter(|grant: &PairedGrant| {
            grant.validate()
                && expected_pair
                    .as_ref()
                    .is_none_or(|&(runtime_id, grant_id, _, ref target)| {
                        grant.runtime_id == runtime_id
                            && grant.grant_id == grant_id
                            && match target {
                                PairTarget::Enrollment(_) => grant.relay_uaid.is_some(),
                                PairTarget::Device { .. } | PairTarget::Join(_) => {
                                    grant.relay_uaid.as_deref()
                                        == Some(format!("uaid:cluster:{runtime_id}").as_str())
                                }
                            }
                    })
        })
        .ok_or_else(|| (502, json!({"error":"broker_grant_invalid"})))?;
    if let Some((_, _, owner, target)) = &expected_pair {
        owner.verify(home)?;
        if let PairTarget::Enrollment(intent) = target {
            intent.live(home)?;
        }
    }
    let _config = crate::guard_config_update::io::WriteLock::acquire(home)
        .map_err(|_| (409, json!({"error":"network_state_busy"})))?;
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    gate(home)?;
    owner_access::check_generation(home, generation)?;
    match expected_pair {
        Some((runtime_id, _, _, PairTarget::Enrollment(intent))) => {
            intent.verify_pair_locked(home, runtime_id)?
        }
        Some((_, _, _, PairTarget::Join(device))) => {
            check_join_device(home, device)?;
        }
        Some((runtime_id, _, _, PairTarget::Device { network, reference })) => {
            let state = core::load(home);
            if !mls_lifecycle::active_member(&state, network)
                || network_status::device_reference(&state, network).as_deref() != Some(reference)
            {
                return Err((409, json!({"error":"network_selection_changed"})));
            }
            if state
                .networks
                .iter()
                .find(|item| item.network_id == network)
                .and_then(|item| item.membership_routing.as_ref())
                .is_some_and(|route| !route.uses_runtime(runtime_id))
            {
                return Err((409, json!({"error":"network_reply_profile_mismatch"})));
            }
        }
        None => {}
    }
    // Save the index first. A failed secret write leaves an inactive index
    // entry, which readers ignore and a future pairing can reclaim.
    relay_worker::record_membership_runtime(home, &grant.runtime_id)?;
    store_grant(&mut store, &grant)
}

// A new member has no Cluster to bind to yet. Only provision an unaddressed
// local join identity. Never replace an existing destination on a retry.
fn check_join_device(home: &Path, device: &str) -> Result<(), (u16, Value)> {
    let state = core::load(home);
    if state.recovery.required
        || state.device_key_id != device
        || preferred_relay_address(home, &state).is_some()
    {
        return Err((409, json!({"error":"network_selection_changed"})));
    }
    mls_lifecycle::pending_member(&state)?;
    Ok(())
}

fn grant_key(runtime_id: &str) -> String {
    format!("agent_network/broker_grant/{runtime_id}")
}

fn store_grant(store: &mut EncryptedFileSecretStore, grant: &PairedGrant) -> Reply {
    let key = grant_key(&grant.runtime_id);
    let encoded = Zeroizing::new(
        serde_json::to_string(grant)
            .map_err(|_| (500, json!({"error":"network_state_invalid"})))?,
    );
    store
        .set_secret(&key, &encoded)
        .map_err(|_| (500, json!({"error":"network_state_write_failed"})))?;
    Ok(json!({
        "runtime_id": &grant.runtime_id,
        "grant_id": &grant.grant_id,
        "expires_at": &grant.expires_at,
        "state": "paired",
        "relay_uaid": &grant.relay_uaid
    }))
}

fn load_grant(home: &Path, body: &Value) -> Result<PairedGrant, (u16, Value)> {
    let Some(runtime_id) = bounded_ascii(body.get("runtime_id"), 36).filter(|value| is_uuid(value))
    else {
        return Err((400, json!({"error":"broker_runtime_id_required"})));
    };
    read_grant(&mut EncryptedFileSecretStore::new(home), &runtime_id)
        .ok_or_else(|| (409, json!({"error":"broker_pairing_required"})))
}

fn read_grant(store: &mut EncryptedFileSecretStore, runtime_id: &str) -> Option<PairedGrant> {
    store
        .get_secret(&grant_key(runtime_id))
        .map(Zeroizing::new)
        .and_then(|stored| serde_json::from_str::<PairedGrant>(&stored).ok())
        .filter(|grant| grant.runtime_id == runtime_id && grant.validate())
}

fn preferred_addressed_grant(home: &Path, state: &State) -> Option<PairedGrant> {
    let mut store = EncryptedFileSecretStore::new(home);
    state
        .membership_runtimes
        .iter()
        .rev()
        .filter_map(|id| read_grant(&mut store, id))
        .find(|grant| grant.relay_uaid.is_some())
}

pub(super) fn preferred_relay_address(home: &Path, state: &State) -> Option<String> {
    preferred_addressed_grant(home, state).and_then(|mut grant| grant.relay_uaid.take())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Quote {
    quote_id: String,
    expires_at: String,
    registration_fee_credits: Option<u64>,
}

fn exact(body: &Value, fields: &[&str]) -> Result<(), (u16, Value)> {
    if body
        .as_object()
        .is_some_and(|m| m.len() == fields.len() && fields.iter().all(|k| m.contains_key(*k)))
    {
        return Ok(());
    }
    Err((400, json!({"error":"invalid_enrollment_request"})))
}

fn quote(home: &Path, body: &Value) -> Reply {
    gate(home)?;
    if body.get("link_existing_uaid").is_some() {
        return link::preview(home, body);
    }
    exact(body, &["agent_ref", "network_id"])?;
    let access = Owner::resolve(home)?;
    let mut intent = Intent::select(home, body, &access)?;
    let raw = access.request(home, Action::Quote, &json!({}))?;
    let quote: Quote = serde_json::from_slice(&raw)
        .ok()
        .filter(|quote: &Quote| {
            is_uuid(&quote.quote_id)
                && not_expired(&quote.expires_at)
                && quote
                    .registration_fee_credits
                    .is_some_and(|fee| fee <= i32::MAX as u64)
        })
        .ok_or_else(|| (502, json!({"error":"broker_quote_invalid"})))?;
    intent.persist_quote(home, &quote)?;
    Ok(
        json!({"intent_id":intent.id,"quote_id":quote.quote_id,"expires_at":quote.expires_at,
            "registration_fee_credits":quote.registration_fee_credits,"billing":access.billing_preview(),
            "profile_scope":profiles::scope(&access)}),
    )
}

fn registration_identity(body: &Value) -> Result<(&str, String), (u16, Value)> {
    let Some(display_name) = body
        .get("display_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| {
            (1..=120).contains(&name.encode_utf16().count()) && !name.chars().any(char::is_control)
        })
    else {
        return Err((400, json!({"error":"display_name_invalid"})));
    };
    let Some(provider) = bounded_ascii(body.get("declared_provider"), 32) else {
        return Err((400, json!({"error":"declared_provider_required"})));
    };
    Ok((display_name, provider))
}

pub(crate) fn broker_pair(home: &Path, body: &Value) -> (u16, Value) {
    if body.get("profile_version").is_some() {
        return profiles::manage(home, body)
            .map_or_else(std::convert::identity, |value| (200, value));
    }
    let result = if body.get("intent_id").is_some() {
        enrollment::pair_enrollment(home, body)
    } else {
        pair(home, body)
    };
    result.map_or_else(std::convert::identity, |value| (201, value))
}

pub(crate) fn broker_quote(home: &Path, body: &Value) -> (u16, Value) {
    quote(home, body)
        .map(|value| (200, value))
        .unwrap_or_else(|error| error)
}

pub(crate) fn broker_register(home: &Path, body: &Value) -> (u16, Value) {
    let result = if body.get("list_owned").is_some() {
        link::list_owned(home, body)
    } else if body.get("quote_id").is_some() {
        enrollment::enroll_runtime(home, body)
    } else {
        link::register_owned(home, body)
    };
    match result {
        Ok(value) if value["registration"] == "pending" => (202, value),
        Ok(value) => (200, value),
        Err(error) => error,
    }
}

pub(crate) fn broker_registration_status(home: &Path, body: &Value) -> (u16, Value) {
    enrollment::enrollment_status(home, body)
        .map(|value| (200, value))
        .unwrap_or_else(|error| error)
}

#[cfg(test)]
mod tests;
