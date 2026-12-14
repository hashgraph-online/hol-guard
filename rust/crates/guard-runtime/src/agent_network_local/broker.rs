use super::*;
use super::{core::gate, delivery::bounded_ascii};
use crate::cloud_bundle_fetch::{brokered, SyncError};
use crate::encrypted_secret_store::EncryptedFileSecretStore;
use guard_command::agent_network_transport::enrollment::OwnerAuthorization;
use guard_command::agent_network_transport::{self, is_uuid, BrokerOperation, BrokerResponse};
use zeroize::Zeroize;

pub(super) mod context_dispatch;
mod enrollment;
pub(super) mod intent;
mod link;
pub(crate) use intent::broker_intent;
use intent::Intent;
use owner_access::{Action, Owner};
mod owner_access;
pub(crate) use owner_access::clear_owner_access;
mod membership;
pub(crate) use membership::broker_membership_poll;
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
    let generation = owner_access::generation(home)?;
    let (code, assertion) = capability(home);
    if code != 200 {
        return Err((code, assertion));
    }
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(assertion.to_string());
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

fn complete_pairing(
    home: &Path,
    code: &str,
    expected_pair: Option<(&str, &str, &Owner, &Intent)>,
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
                && expected_pair.is_none_or(|(runtime_id, grant_id, _, _)| {
                    grant.runtime_id == runtime_id
                        && grant.grant_id == grant_id
                        && grant.relay_uaid.is_some()
                })
        })
        .ok_or_else(|| (502, json!({"error":"broker_grant_invalid"})))?;
    if let Some((_, _, owner, intent)) = expected_pair {
        owner.verify(home)?;
        intent.live(home)?;
    }
    let _config = crate::guard_config_update::io::WriteLock::acquire(home)
        .map_err(|_| (409, json!({"error":"network_state_busy"})))?;
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    gate(home)?;
    owner_access::check_generation(home, generation)?;
    if let Some((runtime_id, _, _, intent)) = expected_pair {
        intent.verify_pair_locked(home, runtime_id)?;
    }
    // Save the index first. A failed secret write leaves an inactive index
    // entry, which readers ignore and a future pairing can reclaim.
    relay_worker::record_membership_runtime(home, &grant.runtime_id)?;
    store_grant(&mut store, &grant)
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
            "registration_fee_credits":quote.registration_fee_credits,"billing":access.billing_preview()}),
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
    let result = if body.get("quote_id").is_some() {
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
mod tests {
    use super::*;

    #[test]
    fn quote_and_pair_require_opt_in_before_processing_credentials() {
        let home = tempfile::tempdir().unwrap();
        let expected = gate(home.path()).unwrap_err();
        assert_eq!(broker_quote(home.path(), &json!({})), expected);
        assert_eq!(broker_pair(home.path(), &json!({})), expected);
        assert_eq!(broker_register(home.path(), &json!({})), expected);
        assert_eq!(
            broker_registration_status(home.path(), &json!({})),
            expected
        );
    }

    #[test]
    fn paired_bearer_is_encrypted_and_omitted_from_the_daemon_reply() {
        let home = tempfile::tempdir().unwrap();
        let mut grant = PairedGrant {
            grant_id: "6a370b6e-842b-40fe-9b76-2f1fa66c4132".to_owned(),
            runtime_id: "68294d43-217b-4e5b-8fac-1ef6759653a8".to_owned(),
            token: format!("hol_agt_{}", "A".repeat(43)),
            scopes: vec!["network:relay".to_owned()],
            expires_at: (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339(),
            relay_uaid: None,
        };
        assert!(grant.validate());
        let mut store = EncryptedFileSecretStore::new(home.path());
        let reply = store_grant(&mut store, &grant).unwrap();
        assert_eq!(reply["state"], "paired");
        assert!(reply.get("token").is_none());
        let secret_id = format!("agent_network/broker_grant/{}", grant.runtime_id);
        let mut store = EncryptedFileSecretStore::new(home.path());
        let raw = std::fs::read(store.path_for(&secret_id)).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains(&grant.token));
        let restored = Zeroizing::new(store.get_secret(&secret_id).unwrap());
        let restored: PairedGrant = serde_json::from_str(&restored).unwrap();
        assert!(restored.token == grant.token);
        assert_eq!(restored.relay_uaid, None);
        grant.relay_uaid = Some("uaid:aid:linked-runtime".to_owned());
        assert!(grant.validate());
        assert_eq!(
            store_grant(&mut store, &grant).unwrap()["relay_uaid"],
            "uaid:aid:linked-runtime"
        );
        relay_worker::record_membership_runtime(home.path(), &grant.runtime_id).unwrap();
        assert_eq!(
            preferred_relay_address(home.path(), &core::load(home.path())),
            grant.relay_uaid
        );
        grant.relay_uaid = Some("uaid:".to_owned());
        assert!(!grant.validate());
        grant.relay_uaid = None;
        grant.scopes.push("message:send".to_owned());
        assert!(!grant.validate());
    }

    #[test]
    fn confirmed_invite_routes_the_next_commit_to_existing_members_only() {
        use crate::agent_network_mls::LocalMlsMember;
        use openmls::prelude::tls_codec::Serialize as _;

        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        let (status, created) = core::create_enabled(home, &json!({"display_name":"Test"}));
        assert_eq!(status, 201);
        let network_id = created["network_id"].as_str().unwrap();
        let invite = |identity: &str, address: &str| {
            let member = LocalMlsMember::new(identity.as_bytes()).unwrap();
            let package = member.key_package().unwrap();
            let wire = package.key_package().tls_serialize_detached().unwrap();
            json!({
                "network_id":network_id,
                "key_package":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(wire),
                "confirmed_relay_uaid":address
            })
        };
        let alice = invite("alice-device", "uaid:aid:alice");
        assert_eq!(mls_lifecycle::add_member_enabled(home, &alice).0, 409);
        assert!(core::load(home).networks[0].mls_add_updates.is_empty());

        let grant = PairedGrant {
            grant_id: "6a370b6e-842b-40fe-9b76-2f1fa66c4132".to_owned(),
            runtime_id: "68294d43-217b-4e5b-8fac-1ef6759653a8".to_owned(),
            token: format!("hol_agt_{}", "A".repeat(43)),
            scopes: vec!["network:relay".to_owned()],
            expires_at: (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339(),
            relay_uaid: Some("uaid:aid:owner".to_owned()),
        };
        store_grant(&mut EncryptedFileSecretStore::new(home), &grant).unwrap();
        relay_worker::record_membership_runtime(home, &grant.runtime_id).unwrap();
        let (status, first) = mls_lifecycle::add_member_enabled(home, &alice);
        assert_eq!(status, 201, "{first}");
        assert_eq!(first["relay_enabled"], true);
        assert_eq!(
            mls_lifecycle::add_member_enabled(home, &alice),
            (201, first)
        );
        let mut duplicate_device = invite("alice-device", "uaid:aid:unused");
        duplicate_device
            .as_object_mut()
            .unwrap()
            .remove("confirmed_relay_uaid");
        assert_eq!(
            mls_lifecycle::add_member_enabled(home, &duplicate_device).1["error"],
            "network_mls_member_exists"
        );
        assert!(core::load(home).membership_outbox.is_empty());

        let bob = invite("bob-device", "uaid:aid:bob");
        let (status, second) = mls_lifecycle::add_member_enabled(home, &bob);
        assert_eq!(status, 201, "{second}");
        let duplicated_address = invite("different-device", "uaid:aid:alice");
        assert_eq!(
            mls_lifecycle::add_member_enabled(home, &duplicated_address).0,
            409
        );
        let mut state = core::load(home);
        assert_eq!(state.networks[0].mls_add_updates.len(), 2);
        assert_eq!(state.membership_outbox.len(), 1);
        let queued = serde_json::to_value(&state.membership_outbox[0]).unwrap();
        assert_eq!(queued["recipient_uaid"], "uaid:aid:alice");
        assert_eq!(queued["envelope"]["recipient_key_id"], "alice-device");
        assert_eq!(queued["envelope"]["ciphertext"], second["commit"]);

        state
            .membership_outbox
            .resize(512, state.membership_outbox[0].clone());
        core::save(home, &state).unwrap();
        let mut offline = invite("offline-device", "uaid:aid:unused");
        offline
            .as_object_mut()
            .unwrap()
            .remove("confirmed_relay_uaid");
        let (status, offline) = mls_lifecycle::add_member_enabled(home, &offline);
        assert_eq!(status, 201, "{offline}");
        assert_eq!(offline["relay_queued"], false);

        let remove = |member_index, request_id, epoch| {
            mls_lifecycle::remove_member_enabled(
                home,
                &json!({
                    "network_id":network_id,"member_index":member_index,"request_id":request_id,"epoch":epoch,
                }),
            )
        };
        let (status, bob_removed) = remove(2, "remove-bob", &offline["mls_epoch"]);
        assert_eq!(status, 201, "{bob_removed}");
        assert_eq!(bob_removed["relay_queued"], false);
        let (status, retry) = remove(2, "remove-bob", &offline["mls_epoch"]);
        assert_eq!(status, 201, "{retry}");
        assert_eq!(retry["commit"], bob_removed["commit"]);
        assert_eq!(retry["relay_queued"], false);
        assert_eq!(
            mls_lifecycle::add_member_enabled(home, &bob).1["error"],
            "network_invite_no_longer_active"
        );
        let (status, alice_removed) = remove(1, "remove-alice", &bob_removed["mls_epoch"]);
        assert_eq!(status, 201, "{alice_removed}");
        assert_eq!(alice_removed["relay_queued"], true);
        let state = core::load(home);
        assert!(state.networks[0].membership_routing.is_none());
        assert_eq!(state.membership_outbox.len(), 1);
        let queued = serde_json::to_value(&state.membership_outbox[0]).unwrap();
        assert_eq!(queued["recipient_uaid"], "uaid:aid:alice");
        let envelope = &queued["envelope"];
        assert_eq!(envelope["recipient_key_id"], "alice-device");
        assert_eq!(envelope["ciphertext"], alice_removed["commit"]);
        let id = envelope["message_id"].as_str().unwrap();
        let delivery = membership_outbox::prepare_attempt(home, &grant, id)
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::to_value(delivery).unwrap()["envelope"],
            *envelope
        );
        let mut state = core::load(home);
        state.networks[0].mls_removal_receipts.clear();
        core::save(home, &state).unwrap();
        assert!(membership_outbox::prepare_attempt(home, &grant, id)
            .unwrap()
            .is_none());
        assert!(core::load(home).membership_outbox.is_empty());
    }
}
