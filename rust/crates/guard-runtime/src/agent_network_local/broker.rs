use super::core::{capability, gate};
use super::delivery::bounded_ascii;
use super::*;
use crate::cloud_bundle_fetch::{brokered, SyncError};
use crate::encrypted_secret_store::EncryptedFileSecretStore;
use guard_command::agent_network_transport::{self, is_uuid, BrokerOperation, BrokerResponse};
use zeroize::Zeroize;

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
    }
}

fn exchange(
    home: &Path,
    operation: BrokerOperation<'_>,
    body: &Value,
) -> Result<Zeroizing<Vec<u8>>, (u16, Value)> {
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
        Ok(BrokerResponse::Accepted(body)) => Ok(Zeroizing::new(body)),
        Ok(BrokerResponse::Refused(401 | 403)) => {
            Err((403, json!({"error":"broker_authorization_failed"})))
        }
        Ok(BrokerResponse::Refused(404))
            if matches!(operation, BrokerOperation::MembershipReceipt { .. }) =>
        {
            Err((404, json!({"error":"broker_membership_receipt_not_found"})))
        }
        Ok(BrokerResponse::Refused(404)) => {
            Err((503, json!({"error":"broker_network_unavailable"})))
        }
        Ok(BrokerResponse::Refused(429)) => Err((429, json!({"error":"broker_rate_limited"}))),
        _ => Err((503, json!({"error":"broker_unavailable"}))),
    }
}

fn pair(home: &Path, body: &Value) -> Reply {
    gate(home)?;
    let Some(code) = bounded_ascii(body.get("pairing_code"), 128).map(Zeroizing::new) else {
        return Err((400, json!({"error":"pairing_code_required"})));
    };
    if !valid_bearer(&code, "hol_pair_", 32) {
        return Err((400, json!({"error":"pairing_code_invalid"})));
    }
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
    let raw = exchange(
        home,
        BrokerOperation::Pair,
        &json!({"pairingCode": code.as_str()}),
    )?;
    let grant: PairedGrant = serde_json::from_slice(&raw)
        .ok()
        .filter(PairedGrant::validate)
        .ok_or_else(|| (502, json!({"error":"broker_grant_invalid"})))?;
    gate(home)?;
    let reply = store_grant(&mut store, &grant)?;
    relay_worker::record_membership_runtime(home, &grant.runtime_id)?;
    Ok(reply)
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
        "state": "paired"
    }))
}

fn load_grant(home: &Path, body: &Value) -> Result<PairedGrant, (u16, Value)> {
    let Some(runtime_id) = bounded_ascii(body.get("runtime_id"), 36).filter(|value| is_uuid(value))
    else {
        return Err((400, json!({"error":"broker_runtime_id_required"})));
    };
    EncryptedFileSecretStore::new(home)
        .get_secret(&grant_key(&runtime_id))
        .map(Zeroizing::new)
        .and_then(|stored| serde_json::from_str::<PairedGrant>(&stored).ok())
        .filter(|grant| grant.runtime_id == runtime_id && grant.validate())
        .ok_or_else(|| (409, json!({"error":"broker_pairing_required"})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Quote {
    quote_id: String,
    expires_at: String,
    registration_fee_credits: Option<u64>,
}

fn owner_key(body: &Value) -> Result<Zeroizing<String>, (u16, Value)> {
    let Some(key) = bounded_ascii(body.get("owner_key"), 512).map(Zeroizing::new) else {
        return Err((400, json!({"error":"owner_key_required"})));
    };
    if !key.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err((400, json!({"error":"owner_key_invalid"})));
    }
    Ok(key)
}

fn quote(home: &Path, body: &Value) -> Reply {
    gate(home)?;
    let key = owner_key(body)?;
    let raw = exchange(home, BrokerOperation::Quote { owner_key: &key }, &json!({}))?;
    let quote: Quote = serde_json::from_slice(&raw)
        .ok()
        .filter(|quote: &Quote| is_uuid(&quote.quote_id) && not_expired(&quote.expires_at))
        .ok_or_else(|| (502, json!({"error":"broker_quote_invalid"})))?;
    Ok(
        json!({"quote_id":quote.quote_id,"expires_at":quote.expires_at,"registration_fee_credits":quote.registration_fee_credits}),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LinkedRuntime {
    runtime_id: String,
    uaid: String,
    registration: String,
}

fn register_owned(home: &Path, body: &Value) -> Reply {
    gate(home)?;
    let key = owner_key(body)?;
    let Some(uaid) = bounded_ascii(body.get("link_existing_uaid"), 512).filter(|value| {
        value.len() >= 4
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'))
    }) else {
        return Err((400, json!({"error":"owned_uaid_required"})));
    };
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
    let raw = exchange(
        home,
        BrokerOperation::RegisterOwned { owner_key: &key },
        &json!({"displayName":display_name,"declaredProvider":provider,"linkExistingUaid":&uaid}),
    )?;
    let linked: LinkedRuntime = serde_json::from_slice(&raw)
        .ok()
        .filter(|runtime: &LinkedRuntime| {
            is_uuid(&runtime.runtime_id) && runtime.uaid == uaid && runtime.registration == "linked"
        })
        .ok_or_else(|| (502, json!({"error":"broker_runtime_invalid"})))?;
    Ok(json!({"runtime_id":linked.runtime_id,"uaid":linked.uaid,"registration":"linked"}))
}

pub(crate) fn broker_pair(home: &Path, body: &Value) -> (u16, Value) {
    pair(home, body)
        .map(|value| (201, value))
        .unwrap_or_else(|error| error)
}

pub(crate) fn broker_quote(home: &Path, body: &Value) -> (u16, Value) {
    quote(home, body)
        .map(|value| (200, value))
        .unwrap_or_else(|error| error)
}

pub(crate) fn broker_register(home: &Path, body: &Value) -> (u16, Value) {
    register_owned(home, body)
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
        grant.scopes.push("message:send".to_owned());
        assert!(!grant.validate());
    }
}
