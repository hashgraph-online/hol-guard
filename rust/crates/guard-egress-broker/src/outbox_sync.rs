//! Bringing a remote's state into staging for the outbox (GSB-T091).

use sha2::{Digest, Sha256};

use super::{Outbox, MAX_ADVERTISEMENT};
use crate::outbox_queue::Stored;
use crate::outbox_remote::{PinnedRemote, Service, Transport};
use crate::outbox_staging::Staging;
use crate::outbox_wire::Push;
use crate::outbox_wire::{accepted_refs, read_advertisement, skip_acknowledgement, want_request};

/// The remote's state for one push, as its advertisement gave it.
pub(super) struct Synced {
    /// The default branch's tip, when the remote names one.
    pub head: Option<String>,
    /// Every tip the advertisement gave for the push's refs and the
    /// default branch, each now in staging.
    pub bases: Vec<String>,
}

/// Bring the remote's tips for the refs the push names, and its default
/// branch, into staging. Tips kept from earlier pushes only help the fetch.
pub(super) fn sync(
    staging: &Staging,
    transport: &Transport<'_>,
    remote: &PinnedRemote,
    push: &Push<'_>,
) -> Option<Synced> {
    let response = transport
        .advertise(&remote.remote, Service::UploadPack)
        .ok()?;
    if response.status != 200 {
        return None;
    }
    let body = response.read_all(MAX_ADVERTISEMENT)?;
    let advertised = read_advertisement(&body, Service::UploadPack.name())?;
    let mut tips: Vec<(String, String)> = push
        .updates
        .iter()
        .filter_map(|u| {
            advertised
                .get(&u.name)
                .map(|id| (u.name.clone(), id.to_owned()))
        })
        .collect();
    let head = advertised.head_id().map(str::to_owned);
    if let (Some(id), Some(name)) = (&head, &advertised.head) {
        tips.push((name.clone(), id.clone()));
    }
    let mut wants: Vec<String> = tips
        .iter()
        .map(|(_, id)| id.clone())
        .filter(|id| !staging.has(id))
        .collect();
    wants.sort();
    wants.dedup();
    if !wants.is_empty() {
        let request = want_request(&wants, &staging.kept());
        let mut answer = transport
            .call(&remote.remote, Service::UploadPack, request)
            .ok()?;
        if answer.status != 200 {
            return None;
        }
        skip_acknowledgement(&mut answer.body)?;
        if !staging.index(&mut answer.body) {
            return None;
        }
    }
    for (name, id) in &tips {
        staging.keep(&format!("remote/{}", name_key(name)), id);
    }
    let mut bases: Vec<String> = tips.into_iter().map(|(_, id)| id).collect();
    bases.sort();
    bases.dedup();
    Some(Synced { head, bases })
}

/// Keep the tips the remote's report says it took, as hints for the next
/// fetch. A status alone says nothing about each ref.
pub(super) fn keep_accepted(
    outbox: &Outbox,
    remote: &PinnedRemote,
    push: &Push<'_>,
    stored: &Stored,
) {
    if stored.status != 200 {
        return;
    }
    let accepted = accepted_refs(push, &stored.body);
    let _work = outbox.work.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(staging) = Staging::open(outbox.git(), &outbox.config.staging.join(&remote.id)) else {
        return;
    };
    for update in push.updates.iter().filter(|u| !u.deletes()) {
        if accepted.contains(&update.name) {
            staging.keep(&format!("remote/{}", name_key(&update.name)), &update.new);
        }
    }
}

fn name_key(name: &str) -> String {
    hex::encode(&Sha256::digest(name.as_bytes())[..12])
}
