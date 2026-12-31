//! Only the Cloud issuer and the broker verify signatures and authorize requests.
//! These extra client checks prevent mixing pairings across an account switch.
use super::*;
use crate::cloud_bundle_fetch::auth_error;
use crate::package_authority_op::ResidentSupplyChainStore;
use agent_network_transport::enrollment::{self as oauth, DeviceKey};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use guard_contracts::AgentNetworkAlphaCapability;
use serde_json::Map;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

mod issuance;
mod recipient;
pub(super) use issuance::{relay_capability, verify_relay_binding};

const ISSUER: &str = "https://hol.org";
const SCOPE: &str = "network:enroll";
type Failure = (u16, Value);
pub(super) type Binding = [u8; 32];

fn reconnect() -> Failure {
    (401, json!({"error":"network_consent_required"}))
}

fn unavailable() -> Failure {
    (503, json!({"error":"network_authorization_unavailable"}))
}

fn claims(token: &str, audience: &str, thumbprint: &str, now: i64) -> Option<Value> {
    let body = bound_claims(token, audience, thumbprint, now)?;
    (body["exp"].as_i64()? > now).then_some(body)
}

fn bound_claims(token: &str, audience: &str, thumbprint: &str, now: i64) -> Option<Value> {
    let mut parts = token.split('.');
    let header: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts.next()?).ok()?).ok()?;
    let body: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts.next()?).ok()?).ok()?;
    if header["alg"] != "EdDSA"
        || header["typ"] != "JWT"
        || URL_SAFE_NO_PAD.decode(parts.next()?).ok()?.len() != 64
        || parts.next().is_some()
        || body["iss"] != ISSUER
        || body["aud"] != audience
        || body["client_id"] != "guard-local-daemon"
        || thumbprint.is_empty()
        || body["cnf"]["jkt"] != thumbprint
        || body["machine"]["proofThumbprint"] != thumbprint
        || body["iat"].as_i64()? > now + 30
    {
        return None;
    }
    Some(body)
}

fn binding(claims: &Value) -> Option<Binding> {
    let mut hash = Sha256::new();
    for item in [
        &claims["sub"],
        &claims["workspace"]["workspaceId"],
        &claims["machine"]["machineId"],
        &claims["grant"]["grantId"],
        &claims["cnf"]["jkt"],
    ] {
        let field = item.as_str()?.as_bytes();
        if field.is_empty() {
            return None;
        }
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field);
    }
    Some(hash.finalize().into())
}

struct Pairing {
    recipient: Option<String>,
    account_suffix: String,
    workspace_suffix: String,
    subject: Zeroizing<String>,
    pem: Zeroizing<String>,
    jwk: Map<String, Value>,
    thumbprint: String,
    binding: Binding,
    expires: i64,
}

fn take_secret(map: &mut Map<String, Value>, name: &str) -> Option<Zeroizing<String>> {
    match map.remove(name)? {
        Value::String(v) if !v.is_empty() => Some(Zeroizing::new(v)),
        _ => None,
    }
}

fn display_suffix(id: &Value) -> Option<String> {
    let id = id.as_str()?;
    let suffix = id.get(id.len().saturating_sub(8)..)?;
    (!suffix.is_empty()
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
    .then(|| suffix.to_owned())
}

pub(crate) fn draft_owner(home: &Path) -> Option<Option<Binding>> {
    use guard_command::local_supply_chain::SupplyChainStore;
    let store =
        ResidentSupplyChainStore::new(&home.join(crate::local_store_read::STORE_FILE_NAME), home);
    if store.checked_local_credentials().ok()?.is_none() {
        return Some(None);
    }
    match store.get_oauth_local_credential_health()?["state"].as_str()? {
        "healthy" => {
            // Use the existing pairing only as a local scope. Typing
            // must never refresh credentials or contact a service.
            let credentials =
                crate::package_authority_op::read_guard_oauth_credentials(&store).ok()?;
            let claims = claims(
                credentials["access_token"].as_str()?,
                "local-daemon",
                credentials["dpop_public_jwk_thumbprint"].as_str()?,
                chrono::Utc::now().timestamp(),
            )?;
            Some(Some(binding(&claims)?))
        }
        _ => None,
    }
}

impl Pairing {
    fn read(home: &Path) -> Result<Self, Failure> {
        let store = ResidentSupplyChainStore::new(
            &home.join(crate::local_store_read::STORE_FILE_NAME),
            home,
        );
        let runner = crate::package_authority_op::ResidentGuardSyncRunner {
            auth_context_override: None,
        };
        let context = brokered(|| {
            runner
                .resolve_device_auth(&store, true, false)
                .map_err(auth_error)
        })
        .map_err(|e| match e {
            SyncError::AuthExpired(reason) if reason == "credentials_secret_unavailable" => {
                unavailable()
            }
            SyncError::NotConfigured(_) | SyncError::AuthExpired(_) => reconnect(),
            _ => unavailable(),
        })?;
        Self::parse(context, chrono::Utc::now().timestamp()).ok_or_else(reconnect)
    }

    fn parse(mut context: Map<String, Value>, now: i64) -> Option<Self> {
        let subject = take_secret(&mut context, "access_token")?;
        let mut key = context.remove("dpop_key_material")?;
        let pem = take_secret(key.as_object_mut()?, "private_key_pem")?;
        if context.get("issuer")? != ISSUER || key["algorithm"] != "ES256" {
            return None;
        }
        let thumbprint = key["public_jwk_thumbprint"].as_str()?.to_owned();
        let jwk = key["public_jwk"].as_object()?.clone();
        let parent = claims(&subject, "local-daemon", &thumbprint, now)?;
        if !matches!(
            parent["authMethod"].as_str()?,
            "oauth2_pkce" | "device_code" | "refresh_token"
        ) {
            return None;
        }
        Some(Self {
            recipient: recipient::profile(&parent)?,
            account_suffix: display_suffix(&parent["sub"])?,
            workspace_suffix: display_suffix(&parent["workspace"]["workspaceId"])?,
            subject,
            pem,
            jwk,
            thumbprint,
            binding: binding(&parent)?,
            expires: parent["exp"].as_i64()?,
        })
    }

    fn key(&self) -> DeviceKey<'_> {
        DeviceKey {
            pem: &self.pem,
            jwk: &self.jwk,
        }
    }

    fn validate(&self, raw: &[u8], now: i64) -> Option<Grant> {
        let mut reply: Map<String, Value> = serde_json::from_slice(raw).ok()?;
        let token = take_secret(&mut reply, "access_token")?;
        let ttl = reply.get("expires_in")?.as_i64()?;
        let scope = self.exchange_scope();
        if reply.len() != 4
            || reply.get("token_type")? != "DPoP"
            || reply.get("issued_token_type")? != "urn:ietf:params:oauth:token-type:access_token"
            || reply.get("scope")? != scope
            || !(1..=300).contains(&ttl)
        {
            return None;
        }
        let child = claims(&token, oauth::RESOURCE, &self.thumbprint, now)?;
        let expires = child["exp"].as_i64()?;
        if child["authMethod"] != "token_exchange"
            || child["scope"] != scope
            || child["grant"]["scopeIds"] != json!([scope])
            || !self.matches_recipient(&child)
            || binding(&child)? != self.binding
            || expires > self.expires
            || expires.checked_sub(child["iat"].as_i64()?)? != ttl
        {
            return None;
        }
        Some(Grant {
            token,
            expires,
            binding: self.binding,
        })
    }

    fn exchange(&self) -> Result<Grant, Failure> {
        let now = chrono::Utc::now().timestamp();
        let response = brokered(|| {
            let answer = oauth::exchange(&self.subject, &self.key(), now);
            if guard_command::egress_broker::needs_pending() {
                Err(SyncError::Pending)
            } else {
                Ok(answer)
            }
        })
        .map_err(|_| unavailable())?;
        match response {
            BrokerResponse::Accepted(bytes) => self
                .validate(&Zeroizing::new(bytes), chrono::Utc::now().timestamp())
                .ok_or_else(unavailable),
            BrokerResponse::EnrollmentUnavailable => {
                Err((503, json!({"error":"network_enrollment_unavailable"})))
            }
            BrokerResponse::Refused(400 | 401 | 403) => Err(reconnect()),
            BrokerResponse::Refused(429) => Err((429, json!({"error":"broker_rate_limited"}))),
            _ => Err(unavailable()),
        }
    }
}

struct Grant {
    token: Zeroizing<String>,
    binding: Binding,
    expires: i64,
}

struct IssuedCapability {
    home: PathBuf,
    binding: Binding,
    assertion: AgentNetworkAlphaCapability,
}

// The resident has one active Cloud pairing. Never hold the cache lock over
// I/O. Invalidating a session must not wait behind an outbound exchange.
struct Cache {
    generation: AtomicU64,
    epoch: Mutex<Option<[u8; 32]>>,
    exchange_lock: Mutex<()>,
    grant: Mutex<Option<Grant>>,
    issuance_lock: Mutex<()>,
    capability: Mutex<Option<IssuedCapability>>,
}

pub(crate) fn network_epoch(home: &Path) -> Result<Option<[u8; 32]>, Failure> {
    let path = home.join(crate::guard_config_update::io::LifecycleFile::NetworkEpoch.name());
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(unavailable()),
        Ok(_) => guard_secure_fs::read_stable(&path, 32, false)
            .map_err(|_| unavailable())?
            .bytes
            .try_into()
            .map(Some)
            .map_err(|_| unavailable()),
    }
}

impl Cache {
    const fn new() -> Self {
        Self {
            generation: AtomicU64::new(0),
            epoch: Mutex::new(None),
            exchange_lock: Mutex::new(()),
            grant: Mutex::new(None),
            issuance_lock: Mutex::new(()),
            capability: Mutex::new(None),
        }
    }

    fn generation_for(&self, home: &Path) -> Result<u64, Failure> {
        let mut last = self.epoch.lock().map_err(|_| unavailable())?;
        let current = network_epoch(home)?;
        if *last != current {
            self.clear();
            *last = current;
        }
        Ok(self.generation.load(Ordering::SeqCst))
    }

    fn clear(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut slot) = self.grant.lock() {
            *slot = None;
        }
        if let Ok(mut slot) = self.capability.lock() {
            *slot = None;
        }
    }

    fn check(&self, generation: u64) -> Result<(), Failure> {
        if self.generation.load(Ordering::SeqCst) != generation {
            return Err(reconnect());
        }
        Ok(())
    }

    fn get(
        &self,
        generation: u64,
        binding: Binding,
        exchange: impl FnOnce() -> Result<Grant, Failure>,
    ) -> Result<Zeroizing<String>, Failure> {
        let _serial = self.exchange_lock.lock().map_err(|_| unavailable())?;
        {
            let mut slot = self.grant.lock().map_err(|_| unavailable())?;
            self.check(generation)?;
            if let Some(grant) = slot.as_ref() {
                if grant.binding == binding && grant.expires > chrono::Utc::now().timestamp() + 5 {
                    return Ok(grant.token.clone());
                }
            }
            *slot = None;
        }
        let fresh = exchange()?;
        let mut slot = self.grant.lock().map_err(|_| unavailable())?;
        self.check(generation)?;
        if fresh.binding != binding || fresh.expires <= chrono::Utc::now().timestamp() {
            return Err(reconnect());
        }
        let token = fresh.token.clone();
        *slot = Some(fresh);
        Ok(token)
    }
}

static CACHE: Cache = Cache::new();

pub(super) fn generation(home: &Path) -> Result<u64, Failure> {
    CACHE.generation_for(home)
}

pub(super) fn check_generation(home: &Path, start: u64) -> Result<(), Failure> {
    generation(home)?;
    CACHE.check(start)
}

pub(super) fn broker_capability(home: &Path) -> Result<Value, Failure> {
    let owner = Owner::start(home)?;
    let (status, value) = capability(home);
    owner.resolve_capability(home, status, value)
}

pub(crate) fn clear_owner_access() {
    CACHE.clear();
}

pub(super) enum Action<'a> {
    Quote,
    Register,
    Status(&'a str),
    Pair,
}

pub(super) struct Owner {
    pairing: Pairing,
    generation: u64,
}

impl Owner {
    pub(super) fn authorize_preview(&self, home: &Path) -> Result<(), Failure> {
        if self.recipient_profile().is_some() {
            return Err((403, json!({"error":"inbox_only"})));
        }
        CACHE.get(self.generation, self.binding(), || self.pairing.exchange())?;
        self.verify(home)
    }

    pub(super) fn billing_preview(&self) -> Value {
        json!({"account_suffix":self.pairing.account_suffix,
               "workspace_suffix":self.pairing.workspace_suffix})
    }

    pub(super) fn resolve(home: &Path) -> Result<Self, Failure> {
        let owner = Self::start(home)?;
        let (code, value) = capability(home);
        owner.resolve_capability(home, code, value)?;
        Ok(owner)
    }

    fn resolve_capability(&self, home: &Path, code: u16, value: Value) -> Result<Value, Failure> {
        if code == 200
            && value["device_proof_thumbprint"].as_str() == Some(self.pairing.thumbprint.as_str())
            && value["expires_at"]
                .as_str()
                .is_some_and(|expires| issuance::fresh(expires, chrono::Utc::now()))
        {
            return Ok(value);
        }
        self.issue_capability(home)
    }

    pub(super) fn start(home: &Path) -> Result<Self, Failure> {
        gate(home)?;
        let generation = generation(home)?;
        let pairing = Pairing::read(home).inspect_err(clear_on_reconnect)?;
        CACHE.check(generation)?;
        Ok(Self {
            pairing,
            generation,
        })
    }

    pub(super) fn binding(&self) -> Binding {
        self.pairing.binding
    }

    pub(super) fn recipient_profile(&self) -> Option<&str> {
        self.pairing.recipient.as_deref()
    }

    pub(super) fn verify(&self, home: &Path) -> Result<(), Failure> {
        check_generation(home, self.generation)?;
        gate(home)?;
        let current = Pairing::read(home).inspect_err(clear_on_reconnect)?;
        if current.binding != self.binding() || current.recipient != self.pairing.recipient {
            CACHE.clear();
            return Err(reconnect());
        }
        CACHE.check(self.generation)
    }

    pub(super) fn request(
        &self,
        home: &Path,
        action: Action<'_>,
        body: &Value,
    ) -> Result<Zeroizing<Vec<u8>>, Failure> {
        self.request_checked(home, action, body, || Ok(None))
    }

    pub(super) fn request_checked(
        &self,
        home: &Path,
        action: Action<'_>,
        body: &Value,
        before_send: impl FnOnce() -> Result<Option<Intent>, Failure>,
    ) -> Result<Zeroizing<Vec<u8>>, Failure> {
        self.verify(home)?;
        self.pairing.check_action(&action, body)?;
        let exchange = prepare_exchange(home, ExchangeKind::Enrollment)?;
        self.verify(home)?;
        // Release renewal can perform network I/O. Fetch the short-lived token after it.
        let token = CACHE.get(self.generation, self.binding(), || self.pairing.exchange())?;
        self.verify(home)?;
        let reservation = before_send()?;
        if let Err(error) = self.verify(home) {
            // The Broker has never received this registration or link.
            if let Some(intent) = reservation {
                intent.retire_unspent(home)?;
            }
            return Err(error);
        }
        let owner = OwnerAuthorization {
            token: &token,
            key: self.pairing.key(),
            now: chrono::Utc::now().timestamp(),
        };
        let operation = match action {
            Action::Quote => BrokerOperation::Quote { owner },
            Action::Register => BrokerOperation::Register { owner },
            Action::Status(runtime_id) => BrokerOperation::RegistrationStatus { owner, runtime_id },
            Action::Pair if self.pairing.recipient.is_some() => {
                BrokerOperation::RecipientInbox { owner }
            }
            Action::Pair => BrokerOperation::StartPairing { owner },
        };
        let result = send_exchange(home, exchange, operation, body);
        if matches!(result, Err((403, _))) {
            CACHE.clear();
            return result;
        }
        self.verify(home)?;
        result
    }
}

fn clear_on_reconnect((status, _): &Failure) {
    if *status == 401 {
        CACHE.clear();
    }
}

#[cfg(test)]
mod tests;
