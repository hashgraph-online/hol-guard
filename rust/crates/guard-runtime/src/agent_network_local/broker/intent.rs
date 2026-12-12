//! Local enrollment journal. Neither Swarm identity nor destination goes on the wire.
use super::owner_access::Owner;
use super::*;
use crate::package_authority_op::request_digest_with_limit;

type Failure = (u16, Value);
const LIMIT: usize = 256;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::agent_network_local) struct Intent {
    pub(super) id: String,
    owner: [u8; 32],
    network_id: String,
    agent_ref: String,
    agent: String,
    quote_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    link_digest: Option<String>,
    fee: Option<u64>,
    expires: String,
    confirmation: Option<String>,
    runtime_id: Option<String>,
    #[serde(default)]
    finished: bool,
}

fn stale() -> Failure {
    (409, json!({"error":"network_selection_changed"}))
}

fn target(home: &Path, reference: &str) -> Result<Option<String>, Failure> {
    if reference.len() != 71 || !reference.starts_with("sha256:") {
        return Err(stale());
    }
    let unavailable = || (503, json!({"error":"network_run_lookup_unavailable"}));
    let home = home.canonicalize().map_err(|_| unavailable())?;
    let state_dir = home
        .join("native-runtime")
        .canonicalize()
        .map_err(|_| unavailable())?;
    let id = hex::encode(crate::encrypted_secret_store::random_bytes(16));
    let request = json!({"request_id":id, "schema":"guard-swarm-request.v1",
        "query":{"guard_home":home,"cli_path":"","input":{"action":"enrollment_target","agent_ref":reference}}});
    let digest = request_digest_with_limit(&request, 32768).map_err(|_| unavailable())?;
    let frame = serde_json::to_vec(&json!({"operation":"swarm","request":request}))
        .map_err(|_| unavailable())?;
    let bytes = crate::managed_resident::client_request(
        &state_dir,
        &frame,
        std::time::Duration::from_secs(5),
    )
    .map_err(|_| unavailable())?;
    let reply: Value = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
    if reply["schema"] != "guard-swarm-result.v1"
        || reply["request_id"] != id
        || reply["request_sha256"] != digest
    {
        return Err(unavailable());
    }
    if reply["status"] == "error" && reply["code"] == "swarm_unknown_run" {
        return Ok(None);
    }
    if reply["status"] != "ok" {
        return Err(unavailable());
    }
    let agent = &reply["payload"];
    request_digest_with_limit(
        &(
            agent["id"].as_str().ok_or_else(unavailable)?,
            agent["harness"].as_str().ok_or_else(unavailable)?,
            agent["started"].as_u64().ok_or_else(unavailable)?,
        ),
        1024,
    )
    .map(Some)
    .map_err(|_| unavailable())
}

fn journal<T>(
    home: &Path,
    network: Option<&str>,
    f: impl FnOnce(&mut Vec<Intent>, &[String]) -> Result<T, Failure>,
) -> Result<T, Failure> {
    let _lock = NETWORK_STATE_LOCK.lock().map_err(|_| stale())?;
    gate(home)?;
    let mut state = core::load(home);
    if state.recovery.required
        || network.is_some_and(|id| !state.networks.iter().any(|n| n.network_id == id))
    {
        return Err(stale());
    }
    let result = f(&mut state.enrollments, &state.membership_runtimes)?;
    core::save(home, &state).map_err(|_| (500, json!({"error":"network_state_write_failed"})))?;
    Ok(result)
}

impl Intent {
    pub(super) fn select(home: &Path, body: &Value, owner: &Owner) -> Result<Self, Failure> {
        let network_id = bounded_ascii(body.get("network_id"), 128).ok_or_else(stale)?;
        let agent_ref = bounded_ascii(body.get("agent_ref"), 71).ok_or_else(stale)?;
        let agent = target(home, &agent_ref)?.ok_or_else(stale)?;
        {
            let _lock = NETWORK_STATE_LOCK.lock().map_err(|_| stale())?;
            if !core::load(home)
                .networks
                .iter()
                .any(|n| n.network_id == network_id)
            {
                return Err(stale());
            }
        }
        Ok(Self {
            id: hex::encode(crate::encrypted_secret_store::random_bytes(32)),
            owner: owner.binding(),
            network_id,
            agent_ref,
            agent,
            quote_id: String::new(),
            link_digest: None,
            fee: None,
            expires: String::new(),
            confirmation: None,
            runtime_id: None,
            finished: false,
        })
    }

    pub(super) fn persist_quote(&mut self, home: &Path, q: &Quote) -> Result<(), Failure> {
        self.quote_id.clone_from(&q.quote_id);
        self.fee = q.registration_fee_credits;
        self.expires.clone_from(&q.expires_at);
        self.persist(home)
    }

    pub(super) fn preview_link(&mut self, home: &Path, digest: String) -> Reply {
        self.link_digest = Some(digest);
        self.expires = (chrono::Utc::now() + chrono::Duration::minutes(5)).to_rfc3339();
        self.persist(home)?;
        Ok(
            json!({"intent_id":self.id,"expires_at":self.expires,"quote_id":null,
            "registration_fee_credits":0}),
        )
    }

    pub(super) fn check_link(&self, digest: &str) -> Result<(), Failure> {
        if self.link_digest.as_deref() != Some(digest)
            || self.fee.is_some()
            || !self.quote_id.is_empty()
            || self.finished
            || !not_expired(&self.expires)
        {
            return Err(stale());
        }
        Ok(())
    }

    pub(super) fn persist_link(&self, home: &Path, id: &str) -> Result<(), Failure> {
        journal(home, Some(&self.network_id), |items, _| {
            let digest = self.link_digest.as_deref().ok_or_else(stale)?;
            let item = items
                .iter_mut()
                .find(|i| i.id == self.id && i.owner == self.owner)
                .ok_or_else(stale)?;
            item.check_link(digest)?;
            item.confirmation = Some(digest.to_owned());
            self.attach_to(items, id)
        })
    }

    fn conflicts(&self, items: &[Self], id: &str) -> bool {
        items.iter().any(|i| {
            i.runtime_id.as_deref() == Some(id) && (i.agent != self.agent || i.owner != self.owner)
        })
    }

    fn persist(&self, home: &Path) -> Result<(), Failure> {
        journal(home, Some(&self.network_id), |items, active| {
            if self
                .runtime_id
                .as_deref()
                .is_some_and(|id| self.conflicts(items, id))
            {
                return Err(stale());
            }
            Self::make_room(items, active)?;
            items.push(self.clone());
            Ok(())
        })
    }

    fn make_room(items: &mut Vec<Self>, active: &[String]) -> Result<(), Failure> {
        if items.len() < LIMIT {
            return Ok(());
        }
        items.retain(|i| !i.reclaimable(active));
        // A lost response may represent a debit. Reserve a separate bounded
        // recovery allowance and never evict it just to accept a new purchase.
        let retained = items
            .iter()
            .filter(|i| i.confirmation.is_some() || i.runtime_id.is_some())
            .count();
        if items.len() - retained.min(LIMIT) >= LIMIT {
            return Err((409, json!({"error":"network_enrollment_limit"})));
        }
        Ok(())
    }

    fn reclaimable(&self, active: &[String]) -> bool {
        match &self.runtime_id {
            Some(id) => self.finished && !active.contains(id),
            None => self.confirmation.is_none() && !not_expired(&self.expires),
        }
    }

    pub(super) fn finish(&self, home: &Path, id: &str) -> Result<(), Failure> {
        journal(home, None, |items, _| {
            let item = items
                .iter_mut()
                .find(|i| i.id == self.id && i.owner == self.owner)
                .ok_or_else(stale)?;
            item.check_runtime(id)?;
            item.finished = true;
            Ok(())
        })
    }

    pub(super) fn load(home: &Path, body: &Value, owner: &Owner) -> Result<Self, Failure> {
        let id = body["intent_id"].as_str().ok_or_else(stale)?;
        let _lock = NETWORK_STATE_LOCK.lock().map_err(|_| stale())?;
        let state = core::load(home);
        state
            .enrollments
            .iter()
            .find(|i| i.id == id && i.owner == owner.binding())
            .cloned()
            .ok_or_else(stale)
    }

    pub(super) fn confirm(
        &self,
        home: &Path,
        quote: &str,
        fee: u64,
        name: &str,
        provider: &str,
    ) -> Result<(), Failure> {
        let digest =
            request_digest_with_limit(&(quote, fee, name, provider), 2048).map_err(|_| stale())?;
        self.live(home)?;
        journal(home, Some(&self.network_id), |items, _| {
            let item = items
                .iter_mut()
                .find(|i| i.id == self.id && i.owner == self.owner)
                .ok_or_else(stale)?;
            item.accept(quote, fee, digest)
        })
    }

    pub(super) fn reconcile_only(
        &self,
        quote: &str,
        fee: u64,
        name: &str,
        provider: &str,
    ) -> Result<bool, Failure> {
        let Some(confirmed) = &self.confirmation else {
            return Ok(false);
        };
        let digest =
            request_digest_with_limit(&(quote, fee, name, provider), 2048).map_err(|_| stale())?;
        if *confirmed != digest || self.quote_id != quote || self.fee != Some(fee) {
            return Err(stale());
        }
        // Once the debit may have left Guard, even an unexpired quote is read-only.
        Ok(true)
    }

    fn accept(&mut self, quote: &str, fee: u64, digest: String) -> Result<(), Failure> {
        if self.quote_id != quote || self.fee != Some(fee) {
            return Err(stale());
        }
        // A concurrent request can have loaded the same unconfirmed snapshot.
        // Only the first writer under NETWORK_STATE_LOCK may send a purchase.
        if self.finished || self.confirmation.is_some() || !not_expired(&self.expires) {
            return Err(stale());
        }
        self.confirmation = Some(digest);
        Ok(())
    }

    pub(super) fn live(&self, home: &Path) -> Result<(), Failure> {
        if target(home, &self.agent_ref)?.as_ref() != Some(&self.agent) {
            return Err(stale());
        }
        let _lock = NETWORK_STATE_LOCK.lock().map_err(|_| stale())?;
        if !core::load(home)
            .networks
            .iter()
            .any(|n| n.network_id == self.network_id)
        {
            return Err(stale());
        }
        Ok(())
    }

    pub(super) fn check_runtime(&self, id: &str) -> Result<(), Failure> {
        if self.runtime_id.as_deref() != Some(id) {
            return Err(stale());
        }
        Ok(())
    }

    pub(super) fn prepare_pair(
        &mut self,
        home: &Path,
        id: &str,
        body: &Value,
    ) -> Result<(), Failure> {
        self.check_runtime(id)?;
        if body.get("agent_ref").is_none() {
            if target(home, &self.agent_ref)?.as_ref() != Some(&self.agent) {
                return Err((409, json!({"error":"network_run_ended"})));
            }
            return self.live(home);
        }
        // A replacement is explicit and cannot move an existing relay credential.
        let reference = bounded_ascii(body.get("agent_ref"), 71).ok_or_else(stale)?;
        let replacement = target(home, &reference)?.ok_or_else(stale)?;
        if reference == self.agent_ref && replacement == self.agent {
            return self.live(home);
        }
        if target(home, &self.agent_ref)?.as_ref() == Some(&self.agent) {
            return Err(stale());
        }
        let updated = journal(home, Some(&self.network_id), |items, active| {
            if (active.iter().any(|runtime| runtime == id)
                && load_grant(home, &json!({"runtime_id":id})).is_ok())
                || items
                    .iter()
                    .any(|i| i.id != self.id && i.runtime_id.as_deref() == Some(id))
            {
                return Err(stale());
            }
            let item = items
                .iter_mut()
                .find(|i| {
                    i.id == self.id
                        && i.owner == self.owner
                        && i.agent == self.agent
                        && !i.finished
                        && i.confirmation.is_some()
                })
                .ok_or_else(stale)?;
            item.check_runtime(id)?;
            item.agent_ref = reference;
            item.agent = replacement;
            Ok(item.clone())
        })?;
        *self = updated;
        self.live(home)
    }

    pub(super) fn verify_pair_locked(&self, home: &Path, id: &str) -> Result<(), Failure> {
        let state = core::load(home);
        if state.enrollments.iter().any(|i| {
            i.id == self.id
                && i.owner == self.owner
                && i.agent == self.agent
                && i.runtime_id.as_deref() == Some(id)
        }) && state
            .networks
            .iter()
            .any(|n| n.network_id == self.network_id)
        {
            return Ok(());
        }
        Err(stale())
    }

    pub(super) fn attach(&self, home: &Path, id: &str) -> Result<(), Failure> {
        journal(home, None, |items, _| self.attach_to(items, id))
    }

    pub(super) fn retire_unspent(&self, home: &Path) -> Result<(), Failure> {
        journal(home, None, |items, _| {
            let item = items
                .iter_mut()
                .find(|i| {
                    i.id == self.id
                        && i.owner == self.owner
                        && i.runtime_id.is_none()
                        && i.confirmation == self.confirmation
                        && i.confirmation.is_some()
                        && i.quote_id == self.quote_id
                })
                .ok_or_else(stale)?;
            item.finished = true;
            item.expires = chrono::Utc::now().to_rfc3339();
            item.confirmation = None;
            Ok(())
        })
    }

    pub(super) fn repair_connection(&self, home: &Path) -> Result<bool, Failure> {
        let Some(id) = &self.runtime_id else {
            return Ok(false);
        };
        if load_grant(home, &json!({"runtime_id":id})).is_err() {
            return Ok(false);
        }
        if !self.finished {
            self.finish(home, id)?;
        }
        Ok(true)
    }

    fn attach_to(&self, items: &mut [Self], id: &str) -> Result<(), Failure> {
        if self.conflicts(items, id) {
            return Err(stale());
        }
        let item = items
            .iter_mut()
            .find(|i| {
                i.id == self.id
                    && i.owner == self.owner
                    && i.agent == self.agent
                    && i.confirmation.is_some()
            })
            .ok_or_else(stale)?;
        if item.runtime_id.is_some() {
            return item.check_runtime(id);
        }
        item.runtime_id = Some(id.to_owned());
        Ok(())
    }
}

// Reloading a tab can recover only a receipt belonging to the current
// Cloud pairing. This read never starts an exchange or retries a purchase.
pub(crate) fn broker_intent(home: &Path, body: &Value) -> (u16, Value) {
    let read = || -> Reply {
        gate(home)?;
        exact(body, &["intent_id", "quote_id"])?;
        let access = Owner::resolve(home)?;
        // Sample before reading the journal. A concurrent confirmation that
        // wins before expiry must be observed before we permit a fresh quote.
        let now = chrono::Utc::now();
        let intent = Intent::load(home, body, &access)?;
        if intent.link_digest.is_some() {
            if !body["quote_id"].is_null() || intent.runtime_id.is_none() {
                return Err(stale());
            }
        } else if intent.quote_id.is_empty() || body["quote_id"] != intent.quote_id {
            return Err(stale());
        }
        let expired = chrono::DateTime::parse_from_rfc3339(&intent.expires)
            .is_ok_and(|deadline| deadline <= now);
        // Retire a stale, unspent quote under the same lock as confirmation.
        // If a concurrent submit won, never tell the renderer to discard it.
        let cancelled = !expired
            && intent.confirmation.is_none()
            && intent.runtime_id.is_none()
            && match intent.live(home) {
                Ok(()) => false,
                Err((409, _)) => true,
                Err(error) => return Err(error),
            };
        if cancelled {
            journal(home, None, |items, _| {
                let item = items
                    .iter_mut()
                    .find(|i| {
                        i.id == intent.id
                            && i.owner == intent.owner
                            && i.confirmation.is_none()
                            && i.runtime_id.is_none()
                    })
                    .ok_or_else(stale)?;
                // Keep a recoverable tombstone if this response is lost.
                item.expires = now.to_rfc3339();
                Ok(())
            })?;
        }
        let connected = intent.repair_connection(home)?;
        access.verify(home)?;
        Ok(
            json!({"runtime_id":intent.runtime_id,"confirmed":intent.confirmation.is_some(),
            "expired":expired,"cancelled":cancelled,"connected":connected}),
        )
    };
    read().map(|v| (200, v)).unwrap_or_else(|e| e)
}

#[cfg(test)]
mod tests;
