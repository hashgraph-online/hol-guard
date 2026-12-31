use super::super::super::release_capability::{
    provisioned_for_build, valid_for_build, MAX_CAPABILITY_BYTES,
};
use super::*;
use crate::package_authority_op::read_guard_oauth_credentials;

pub(super) fn fresh(expires_at: &str, now: chrono::DateTime<chrono::Utc>) -> bool {
    chrono::DateTime::parse_from_rfc3339(expires_at)
        .is_ok_and(|expires| expires > now + chrono::Duration::minutes(2))
}

impl IssuedCapability {
    fn matches(&self, home: &Path, binding: Binding, now: chrono::DateTime<chrono::Utc>) -> bool {
        self.home == home && self.binding == binding && valid_for_build(&self.assertion, now)
    }
}

pub(in super::super) fn relay_capability(home: &Path) -> Result<(Value, Option<Binding>), Failure> {
    gate(home)?;
    let generation = generation(home)?;
    let (binding, thumbprint) = Pairing::stored_identity(home).inspect_err(clear_on_reconnect)?;
    let now = chrono::Utc::now();
    let provisioned = provisioned_for_build(home)
        .ok()
        .filter(|value| value.device_proof_thumbprint.as_deref() == Some(&thumbprint));
    let cached = CACHE
        .capability
        .lock()
        .map_err(|_| unavailable())?
        .as_ref()
        .filter(|cached| cached.matches(home, binding, now))
        .map(|cached| cached.assertion.clone());
    let existing = [provisioned, cached]
        .into_iter()
        .flatten()
        .max_by_key(|value| chrono::DateTime::parse_from_rfc3339(&value.expires_at).ok());
    let encode = |value| serde_json::to_value(value).map_err(|_| unavailable());
    let value = match existing {
        Some(value) if fresh(&value.expires_at, now) => encode(value)?,
        existing => match broker_capability(home) {
            Ok(value) => value,
            Err(error) if error.1["error"] == "network_authorization_unavailable" => {
                let fallback = existing
                    .filter(|value| valid_for_build(value, chrono::Utc::now()))
                    .ok_or(error)?;
                encode(fallback)?
            }
            Err(error) => return Err(error),
        },
    };
    check_generation(home, generation)?;
    verify_relay_binding(home, Some(binding))?;
    Ok((value, Some(binding)))
}

impl Pairing {
    fn stored_identity(home: &Path) -> Result<(Binding, String), Failure> {
        let store = ResidentSupplyChainStore::new(
            &home.join(crate::local_store_read::STORE_FILE_NAME),
            home,
        );
        let mut credentials =
            read_guard_oauth_credentials(&store).map_err(|error| match error {
                guard_command::supply_chain_package_eval::EvalError::NotFound(_) => reconnect(),
                _ => unavailable(),
            })?;
        let token = credentials
            .as_object_mut()
            .and_then(|map| take_secret(map, "access_token"))
            .ok_or_else(reconnect)?;
        let thumbprint = credentials["dpop_public_jwk_thumbprint"]
            .as_str()
            .ok_or_else(reconnect)?;
        if credentials["issuer"] != ISSUER {
            return Err(reconnect());
        }
        // This only compares local account state. The Broker independently
        // authorizes the paired grant, and the assertion must still be valid.
        let claims = bound_claims(
            &token,
            "local-daemon",
            thumbprint,
            chrono::Utc::now().timestamp(),
        )
        .ok_or_else(reconnect)?;
        Ok((
            binding(&claims).ok_or_else(reconnect)?,
            thumbprint.to_owned(),
        ))
    }
}

pub(in super::super) fn verify_relay_binding(
    home: &Path,
    expected: Option<Binding>,
) -> Result<(), Failure> {
    if let Some(expected) = expected {
        let (current, _) = Pairing::stored_identity(home).inspect_err(clear_on_reconnect)?;
        if current != expected {
            CACHE.clear();
            return Err(reconnect());
        }
    }
    Ok(())
}

impl Owner {
    pub(super) fn issue_capability(&self, home: &Path) -> Result<Value, Failure> {
        let _serial = CACHE.issuance_lock.lock().map_err(|_| unavailable())?;
        self.verify(home)?;
        let now = chrono::Utc::now();
        if let Some(cached) = CACHE.capability.lock().map_err(|_| unavailable())?.as_ref() {
            if cached.matches(home, self.binding(), now) && fresh(&cached.assertion.expires_at, now)
            {
                CACHE.check(self.generation)?;
                return serde_json::to_value(&cached.assertion).map_err(|_| unavailable());
            }
        }

        let version = option_env!("HOL_GUARD_PACKAGE_VERSION").ok_or_else(unavailable)?;
        let token = CACHE.get(self.generation, self.binding(), || self.pairing.exchange())?;
        let response = brokered(|| {
            let owner = OwnerAuthorization {
                token: &token,
                key: self.pairing.key(),
                now: chrono::Utc::now().timestamp(),
            };
            let response = oauth::release_capability(owner, version, crate::BUILD_SHA);
            if guard_command::egress_broker::needs_pending() {
                Err(SyncError::Pending)
            } else {
                Ok(response)
            }
        })
        .map_err(|_| unavailable())?;
        let raw = match response {
            BrokerResponse::Accepted(bytes) if bytes.len() <= MAX_CAPABILITY_BYTES => {
                Zeroizing::new(bytes)
            }
            BrokerResponse::Refused(401 | 403) => return Err(reconnect()),
            BrokerResponse::Refused(404 | 409) => {
                return Err((409, json!({"error":"alpha_capability_unavailable"})))
            }
            _ => return Err(unavailable()),
        };
        let assertion: AgentNetworkAlphaCapability =
            serde_json::from_slice(&raw).map_err(|_| unavailable())?;
        // A hosted clock can trail the issuer. Wait once for this assertion to
        // become valid instead of repeatedly fetching a newer start time.
        if let Ok(start) = chrono::DateTime::parse_from_rfc3339(&assertion.issued_at) {
            if let Ok(delay) = (start.to_utc() - chrono::Utc::now()).to_std() {
                if delay <= std::time::Duration::from_secs(3) {
                    std::thread::sleep(delay);
                }
            }
        }
        let now = chrono::Utc::now();
        if !valid_for_build(&assertion, now)
            || !fresh(&assertion.expires_at, now)
            || assertion.device_proof_thumbprint.as_deref() != Some(&self.pairing.thumbprint)
        {
            return Err((503, json!({"error":"alpha_capability_invalid"})));
        }
        self.verify(home)?;
        let value = serde_json::to_value(&assertion).map_err(|_| unavailable())?;
        let mut slot = CACHE.capability.lock().map_err(|_| unavailable())?;
        CACHE.check(self.generation)?;
        *slot = Some(IssuedCapability {
            home: home.to_owned(),
            binding: self.binding(),
            assertion,
        });
        Ok(value)
    }
}
