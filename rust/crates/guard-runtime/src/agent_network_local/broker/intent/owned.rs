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

    pub(in super::super) fn claim_link(&self, home: &Path, digest: &str) -> Result<Self, Failure> {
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
            Ok(item.clone())
        })
    }
}
