use super::*;

impl Intent {
    pub(in super::super) fn preview_link(&mut self, home: &Path, digest: String) -> Reply {
        self.link_digest = Some(digest);
        self.expires = (chrono::Utc::now() + chrono::Duration::minutes(5)).to_rfc3339();
        self.persist(home)?;
        Ok(
            json!({"intent_id":self.id,"expires_at":self.expires,"quote_id":null,
            "registration_fee_credits":0}),
        )
    }

    pub(in super::super) fn check_link(&self, digest: &str) -> Result<(), Failure> {
        if self.link_digest.as_deref() != Some(digest)
            || self.fee.is_some()
            || !self.quote_id.is_empty()
            || self.confirmation.is_some()
            || self.runtime_id.is_some()
            || self.finished
            || !not_expired(&self.expires)
        {
            return Err(stale());
        }
        Ok(())
    }

    pub(super) fn reserve_link(&mut self, digest: &str) -> Result<(), Failure> {
        self.check_link(digest)?;
        self.confirmation = Some(digest.to_owned());
        // The preview deadline gates sending. Hold a separate recovery window
        // for the response, even if the original run ends in the meantime.
        self.expires = (chrono::Utc::now() + chrono::Duration::minutes(5)).to_rfc3339();
        Ok(())
    }

    pub(in super::super) fn claim_link(
        &self,
        home: &Path,
        digest: &str,
        uaid: &str,
    ) -> Result<Self, Failure> {
        self.live(home)?;
        journal(home, Some(&self.network_id), |items, _| {
            let item = items
                .iter_mut()
                .find(|i| {
                    i.id == self.id
                        && i.owner == self.owner
                        && i.agent == self.agent
                        && i.network_id == self.network_id
                })
                .ok_or_else(stale)?;
            item.reserve_link(digest)?;
            item.pending_link_uaid = Some(uaid.to_owned());
            Ok(item.clone())
        })
    }

    pub(super) fn recover_link(&self, home: &Path, access: &Owner) -> Result<(), Failure> {
        let uaid = self.pending_link_uaid.as_deref().ok_or_else(stale)?;
        if self.link_digest.is_none() || self.confirmation != self.link_digest || self.finished {
            return Err(stale());
        }
        let query = json!({"reconcileLink":{"linkExistingUaid":uaid}});
        let past_window = !not_expired(&self.expires);
        let raw = access.request(home, Action::Register, &query)?;
        match super::super::link::recovered_runtime(&raw, uaid)? {
            Some(id) => self.attach_owned(home, &id),
            // Absence during an in-flight request is inconclusive. Only a
            // fresh negative lookup after the transport window can retire it.
            None if past_window => self.retire_unspent(home),
            None => Ok(()),
        }
    }

    // Only a verified free link can replace a completed binding after local
    // disconnect. Paid enrollment and outstanding receipts keep their fences.
    pub(in super::super) fn attach_owned(&self, home: &Path, id: &str) -> Result<(), Failure> {
        let previous = {
            let _lock = NETWORK_STATE_LOCK.lock().map_err(|_| stale())?;
            gate(home)?;
            core::load(home)
                .enrollments
                .iter()
                .find(|item| item.runtime_id.as_deref() == Some(id) && item.agent != self.agent)
                .cloned()
        };
        let Some(previous) = previous else {
            return self.attach(home, id);
        };
        if !previous.finished
            || previous.agent_ref.starts_with("device:")
            || self.agent_ref.starts_with("device:")
            || previous.owner != self.owner
            || previous.network_id != self.network_id
        {
            return Err(stale());
        }
        // Query the resident outside the journal lock. An unavailable resident
        // is never evidence that the old run ended.
        use crate::agent_network_local::resident_read::{lookup, Lookup};
        let presence = lookup(
            home,
            Lookup::RunPresence {
                agent_ref: &previous.agent_ref,
            },
        )?;
        if presence.as_ref().and_then(|p| p["present"].as_bool()) != Some(false) {
            return Err(stale());
        }
        self.live(home)?;
        journal(home, Some(&self.network_id), |items, _| {
            self.replace_disconnected(home, items, id, &previous)
        })
    }

    pub(super) fn replace_disconnected(
        &self,
        home: &Path,
        items: &mut Vec<Self>,
        id: &str,
        previous: &Self,
    ) -> Result<(), Failure> {
        let reserved = items.iter().any(|item| {
            item.id == self.id
                && item.owner == self.owner
                && item.agent == self.agent
                && item.network_id == self.network_id
                && item.matches_reference(&Value::Null)
                && item.pending_link_uaid.is_some()
                && item.runtime_id.is_none()
                && item.confirmation == item.link_digest
                && item.link_digest == self.link_digest
                && !item.finished
        });
        if !reserved
            || !is_uuid(id)
            || !matches!(
                std::fs::symlink_metadata(EncryptedFileSecretStore::new(home).path_for(&grant_key(id))),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound
            )
        {
            return Err(stale());
        }
        let mut found = false;
        for old in items
            .iter()
            .filter(|item| item.runtime_id.as_deref() == Some(id))
        {
            if !old.finished
                || old.owner != self.owner
                || old.network_id != self.network_id
                || old.agent != previous.agent
                || old.agent_ref != previous.agent_ref
            {
                return Err(stale());
            }
            found |= old.id == previous.id;
        }
        if !found {
            return Err(stale());
        }
        items.retain(|item| item.runtime_id.as_deref() != Some(id));
        self.attach_to(items, id)
    }
}
