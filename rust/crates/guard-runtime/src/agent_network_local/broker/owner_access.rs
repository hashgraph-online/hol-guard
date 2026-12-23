//! Only the Cloud issuer and the broker verify signatures and authorize requests.
//! These extra client checks prevent mixing pairings across an account switch.
use super::super::release_capability::{valid_for_build, MAX_CAPABILITY_BYTES};
use super::*;
use crate::cloud_bundle_fetch::resolve_auth;
use crate::package_authority_op::ResidentSupplyChainStore;
use agent_network_transport::enrollment::{self as oauth, DeviceKey};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use guard_contracts::AgentNetworkAlphaCapability;
use serde_json::Map;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const ISSUER: &str = "https://hol.org";
const SCOPE: &str = "network:enroll";
type Failure = (u16, Value);
type Binding = [u8; 32];

fn reconnect() -> Failure {
    (401, json!({"error":"network_consent_required"}))
}

fn unavailable() -> Failure {
    (503, json!({"error":"network_authorization_unavailable"}))
}

fn claims(token: &str, audience: &str, thumbprint: &str, now: i64) -> Option<Value> {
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
        || body["exp"].as_i64()? <= now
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

impl Pairing {
    fn read(home: &Path) -> Result<Self, Failure> {
        let store = ResidentSupplyChainStore::new(
            &home.join(crate::local_store_read::STORE_FILE_NAME),
            home,
        );
        let context = brokered(|| resolve_auth(&store, false, None)).map_err(|e| match e {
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
        ) || !parent["scope"]
            .as_str()?
            .split_ascii_whitespace()
            .any(|s| s == "guard:runtime.sync")
        {
            return None;
        }
        Some(Self {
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
        if reply.len() != 4
            || reply.get("token_type")? != "DPoP"
            || reply.get("issued_token_type")? != "urn:ietf:params:oauth:token-type:access_token"
            || reply.get("scope")? != SCOPE
            || !(1..=300).contains(&ttl)
        {
            return None;
        }
        let child = claims(&token, oauth::RESOURCE, &self.thumbprint, now)?;
        let expires = child["exp"].as_i64()?;
        if child["authMethod"] != "token_exchange"
            || child["scope"] != SCOPE
            || child["grant"]["scopeIds"] != json!([SCOPE])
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
        {
            return Ok(value);
        }
        self.issue_capability(home)
    }

    fn start(home: &Path) -> Result<Self, Failure> {
        gate(home)?;
        let generation = generation(home)?;
        let pairing = Pairing::read(home).inspect_err(|_| CACHE.clear())?;
        CACHE.check(generation)?;
        Ok(Self {
            pairing,
            generation,
        })
    }

    fn issue_capability(&self, home: &Path) -> Result<Value, Failure> {
        let _serial = CACHE.issuance_lock.lock().map_err(|_| unavailable())?;
        self.verify(home)?;
        let now = chrono::Utc::now();
        if let Some(cached) = CACHE.capability.lock().map_err(|_| unavailable())?.as_ref() {
            if cached.home == home
                && cached.binding == self.binding()
                && valid_for_build(&cached.assertion, now)
                && chrono::DateTime::parse_from_rfc3339(&cached.assertion.expires_at)
                    .is_ok_and(|expires| expires > now + chrono::Duration::minutes(2))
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
        if !valid_for_build(&assertion, chrono::Utc::now())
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

    pub(super) fn binding(&self) -> Binding {
        self.pairing.binding
    }

    pub(super) fn verify(&self, home: &Path) -> Result<(), Failure> {
        check_generation(home, self.generation)?;
        gate(home)?;
        let current = Pairing::read(home).inspect_err(|_| CACHE.clear())?;
        if current.binding != self.binding() {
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
        let token = CACHE.get(self.generation, self.binding(), || self.pairing.exchange())?;
        self.verify(home)?;
        let reserved_link = before_send()?;
        if let Err(error) = self.verify(home) {
            // Only this pre-transport failure proves Register was never sent.
            // Preserve every uncertain outcome for receipt reconciliation.
            if let Some(link) = reserved_link {
                link.retire_unspent(home)?;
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
            Action::Pair => BrokerOperation::StartPairing { owner },
        };
        let result = exchange(home, operation, body);
        if matches!(result, Err((403, _))) {
            CACHE.clear();
            return result;
        }
        self.verify(home)?;
        result
    }
}

#[cfg(test)]
mod tests;
