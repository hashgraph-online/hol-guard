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

fn target(home: &Path, reference: &str) -> Option<String> {
    if reference.len() != 71 || !reference.starts_with("sha256:") {
        return None;
    }
    let home = home.canonicalize().ok()?;
    let state_dir = home.join("native-runtime").canonicalize().ok()?;
    let id = hex::encode(crate::encrypted_secret_store::random_bytes(16));
    let request = json!({"request_id":id, "schema":"guard-swarm-request.v1",
        "query":{"guard_home":home,"cli_path":"","input":{"action":"enrollment_target","agent_ref":reference}}});
    let digest = request_digest_with_limit(&request, 32768).ok()?;
    let frame = serde_json::to_vec(&json!({"operation":"swarm","request":request})).ok()?;
    let bytes = crate::managed_resident::client_request(
        &state_dir,
        &frame,
        std::time::Duration::from_secs(5),
    )
    .ok()?;
    let reply: Value = serde_json::from_slice(&bytes).ok()?;
    if reply["schema"] != "guard-swarm-result.v1"
        || reply["request_id"] != id
        || reply["request_sha256"] != digest
        || reply["status"] != "ok"
    {
        return None;
    }
    let agent = &reply["payload"];
    request_digest_with_limit(
        &(
            agent["id"].as_str()?,
            agent["harness"].as_str()?,
            agent["started"].as_u64()?,
        ),
        1024,
    )
    .ok()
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
        let agent = target(home, &agent_ref).ok_or_else(stale)?;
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

    pub(super) fn persist_link(&mut self, home: &Path, id: &str) -> Result<(), Failure> {
        self.runtime_id = Some(id.to_owned());
        self.persist(home)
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
        journal(home, None, |items, _| {
            let item = items
                .iter_mut()
                .find(|i| i.id == self.id && i.owner == self.owner)
                .ok_or_else(stale)?;
            item.accept(quote, fee, digest)
        })
    }

    pub(super) fn reconcile_only(
        &self,
        home: &Path,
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
        // Only a receipt lookup is safe when the selected run has ended.
        Ok(self.live(home).is_err() || !not_expired(&self.expires))
    }

    fn accept(&mut self, quote: &str, fee: u64, digest: String) -> Result<(), Failure> {
        if self.quote_id != quote || self.fee != Some(fee) {
            return Err(stale());
        }
        match &self.confirmation {
            Some(previous) if previous == &digest => Ok(()),
            None if not_expired(&self.expires) => {
                self.confirmation = Some(digest);
                Ok(())
            }
            _ => Err(stale()),
        }
    }

    pub(super) fn live(&self, home: &Path) -> Result<(), Failure> {
        if target(home, &self.agent_ref).as_ref() != Some(&self.agent) {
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
            if target(home, &self.agent_ref).as_ref() != Some(&self.agent) {
                return Err((409, json!({"error":"network_run_ended"})));
            }
            return self.live(home);
        }
        // A replacement is explicit and cannot move an existing relay credential.
        let reference = bounded_ascii(body.get("agent_ref"), 71).ok_or_else(stale)?;
        let replacement = target(home, &reference).ok_or_else(stale)?;
        if reference == self.agent_ref && replacement == self.agent {
            return self.live(home);
        }
        if target(home, &self.agent_ref).as_ref() == Some(&self.agent) {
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
        journal(home, None, |items, _| {
            if self.conflicts(items, id) {
                return Err(stale());
            }
            let item = items
                .iter_mut()
                .find(|i| i.id == self.id && i.owner == self.owner)
                .ok_or_else(stale)?;
            if item.runtime_id.is_some() {
                return item.check_runtime(id);
            }
            item.runtime_id = Some(id.to_owned());
            Ok(())
        })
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
        if intent.quote_id.is_empty() || body["quote_id"] != intent.quote_id {
            return Err(stale());
        }
        let expired = chrono::DateTime::parse_from_rfc3339(&intent.expires)
            .is_ok_and(|deadline| deadline <= now);
        Ok(
            json!({"runtime_id":intent.runtime_id,"confirmed":intent.confirmation.is_some(),"expired":expired}),
        )
    };
    read().map(|v| (200, v)).unwrap_or_else(|e| e)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_exact_confirmed_receipt_survives_quote_expiry() {
        let mut item = Intent {
            id: "intent".into(),
            owner: [1; 32],
            network_id: "network".into(),
            agent_ref: "agent".into(),
            agent: "identity".into(),
            quote_id: "quote".into(),
            fee: Some(7),
            expires: (chrono::Utc::now() + chrono::Duration::minutes(1)).to_rfc3339(),
            confirmation: None,
            runtime_id: None,
            finished: false,
        };
        assert!(item.accept("quote", 6, "a".into()).is_err());
        assert!(item.accept("other", 7, "a".into()).is_err());
        assert!(item.accept("quote", 7, "a".into()).is_ok());
        item.expires = "2001-01-01T00:00:00Z".into();
        assert!(!item.reclaimable(&[]));
        let mut uncertain = vec![item.clone(); LIMIT];
        assert!(Intent::make_room(&mut uncertain, &[]).is_ok());
        assert_eq!(uncertain.len(), LIMIT);
        uncertain.resize(2 * LIMIT, item.clone());
        assert!(Intent::make_room(&mut uncertain, &[]).is_err());
        assert!(item.accept("quote", 7, "a".into()).is_ok());
        assert!(item.accept("quote", 7, "b".into()).is_err());
        let home = tempfile::tempdir().unwrap();
        let mut lost = item.clone();
        lost.confirmation =
            Some(request_digest_with_limit(&("quote", 7u64, "agent", "other"), 2048).unwrap());
        assert_eq!(
            lost.reconcile_only(home.path(), "quote", 7, "agent", "other"),
            Ok(true)
        );
        assert!(lost
            .reconcile_only(home.path(), "quote", 7, "other", "other")
            .is_err());
        assert!(item.check_runtime("runtime").is_err());
        item.runtime_id = Some("runtime".into());
        assert!(!item.reclaimable(&[]));
        item.finished = true;
        assert!(!item.reclaimable(&["runtime".into()]));
        assert!(item.reclaimable(&[]));
        assert!(item.check_runtime("runtime").is_ok());
        assert!(item.check_runtime("other").is_err());
        item.confirmation = None;
        item.runtime_id = None;
        assert!(item.reclaimable(&[]));
        assert!(item.accept("quote", 7, "a".into()).is_err());
    }
}
