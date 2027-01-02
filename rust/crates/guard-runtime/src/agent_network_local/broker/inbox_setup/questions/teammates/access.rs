//! Serialize revocation with delivery so a stopped teammate cannot send again.
use super::*;

impl Dispatch<'_> {
    pub(super) fn accept(
        &self,
        slot: String,
        expiry: &str,
        written_replies: bool,
    ) -> Result<Endpoint, (u16, Value)> {
        let mut updated = self.endpoint.clone();
        updated
            .teammate_access
            .retain(|a| a.handle != self.handle && not_expired(&a.expiry));
        if updated.teammate_access.len() >= 64 {
            return Err(changed());
        }
        updated.teammate_access.push(Access {
            handle: self.handle.to_owned(),
            expiry: expiry.to_owned(),
            allowed: true,
            written_replies,
            slot,
            project: self.peer.project.clone(),
        });
        Ok(updated)
    }
}

pub(super) fn forget(home: &Path, owner: &Owner, handle: &str, project: &str, task: &str) -> Reply {
    owner.verify(home)?;
    let _lock = read();
    let mut state = core::load(home);
    let endpoint = state
        .inbox_endpoint
        .as_mut()
        .filter(|e| e.scope == profiles::scope(owner))
        .ok_or_else(changed)?;
    let a = endpoint
        .teammate_access
        .iter()
        .find(|a| a.handle == handle && a.project == project)
        .ok_or_else(changed)?;
    project_brief::forget_task(&mut endpoint.peer_briefs, &a.slot, task);
    endpoint.withdraw_fact(handle, task);
    core::save(home, &state).map_err(|_| changed())?;
    Ok(json!({"state":"forgotten"}))
}

// Serialize peer sends with changes to what the owner shares. Never hold the journal or
// state mutex across transport. Contention is reported before claiming a stop.
pub(super) fn ordered<T>(
    home: &Path,
    operation: impl FnOnce() -> Result<T, (u16, Value)>,
) -> Result<T, (u16, Value)> {
    let lock =
        crate::resident_state::private_lock_file(&home.join(".cluster-peer-send.lock"), home)
            .map_err(|_| changed())?;
    #[cfg(windows)]
    let (lock, _directory_binding) = lock;
    crate::resident_state::try_lock_exclusive_briefly(&lock)
        .map_err(|_| (409, json!({"error":"peer_delivery_busy"})))?;
    operation()
}

pub(super) fn stop(home: &Path, owner: &Owner, handle: &str) -> Reply {
    owner.verify(home)?;
    ordered(home, || {
        let _lock = read();
        let mut state = core::load(home);
        let endpoint = state
            .inbox_endpoint
            .as_mut()
            .filter(|e| e.scope == profiles::scope(owner))
            .ok_or_else(changed)?;
        if let Some(entry) = endpoint
            .teammate_access
            .iter_mut()
            .find(|a| a.handle == handle)
        {
            entry.allowed = false;
            project_brief::forget_peer(&mut endpoint.peer_notes, &entry.slot);
            project_brief::forget_peer(&mut endpoint.peer_briefs, &entry.slot);
        } else {
            let invite = state
                .context_proposals
                .iter()
                .find(|p| {
                    p.package.package_id == handle
                        && p.package.disclosure_class == "cluster-peer-v1"
                        && p.state == "quarantined"
                        && not_expired(&p.package.expires_at)
                        && p.relay_receipt.is_some()
                        && p.verified_source.as_ref().is_some_and(|s| {
                            s.network_id == endpoint.network
                                && s.sender_key_id == endpoint.peer
                                && s.relay_envelope_digest.is_some()
                        })
                })
                .ok_or_else(changed)?;
            endpoint.teammate_access.retain(|a| not_expired(&a.expiry));
            if endpoint.teammate_access.len() >= 64 {
                return Err(changed());
            }
            endpoint.teammate_access.push(Access {
                handle: handle.to_owned(),
                expiry: invite.package.expires_at.clone(),
                allowed: false,
                written_replies: false,
                slot: String::new(),
                project: String::new(),
            });
        }
        endpoint.exchanges.retain(|e| e.handle != handle);
        endpoint.completed.retain(|e| e.handle != handle);
        core::save(home, &state).map_err(|_| changed())?;
        Ok(json!({"state":"stopped"}))
    })
}
