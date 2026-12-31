use super::*;

impl MembershipRouting {
    pub(in crate::agent_network_local) fn context_recipients(&self, dashboard: bool) -> Vec<Value> {
        self.recipients.iter().map(|r| {
            let mut item = json!({"key_id":r.recipient_key_id,"uaid":r.recipient_uaid,"owner_questions":r.owner_questions});
            if dashboard {
                if let Some(label) = &r.local_label {
                    item["local_label"] = json!(label);
                }
            }
            item
        }).collect()
    }

    pub(in crate::agent_network_local) fn remember_invite(
        &mut self,
        peer: &str,
        address: &str,
        questions: bool,
        label: Option<&str>,
    ) {
        if let Some(r) = self
            .recipients
            .iter_mut()
            .find(|r| r.recipient_key_id == peer && r.recipient_uaid == address)
        {
            r.owner_questions = questions;
            r.local_label = label.map(str::to_owned);
        }
    }
}

// A local name at invitation time is never sent to the peer or used for routing.
pub(in crate::agent_network_local) fn invite_options(
    body: &Value,
    direct: bool,
) -> Result<(bool, Option<&str>), (u16, Value)> {
    let invalid = || failure(400, "network_membership_route_invalid");
    let questions = match body.get("owner_questions") {
        None => false,
        Some(Value::Bool(true)) if direct => true,
        _ => return Err(invalid()),
    };
    let label = match body.get("local_label") {
        None => None,
        Some(v) if direct && crate::agent_network_local::broker::profiles::valid_name(v) => {
            v.as_str()
        }
        _ => return Err(invalid()),
    };
    Ok((questions, label))
}

pub(in crate::agent_network_local) fn valid_recipient_uaid(uaid: &str) -> bool {
    static ADDRESS: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    (6..=512).contains(&uaid.len())
        && ADDRESS.get_or_init(|| {
            regex::Regex::new(r"^uaid:[A-Za-z0-9:._-]+(?:;[A-Za-z][A-Za-z0-9_-]*=(?:[A-Za-z0-9:._@~-]|%[0-9A-Fa-f]{2})+)*$")
                .expect("Cluster UAID format")
        }).is_match(uaid)
}

pub(super) fn routing_grant(home: &Path, state: &State, network_id: &str) -> Option<PairedGrant> {
    let existing = state
        .networks
        .iter()
        .find(|network| network.network_id == network_id)?
        .membership_routing
        .as_ref();
    match existing {
        Some(route) => read_grant(&mut EncryptedFileSecretStore::new(home), &route.runtime_id),
        None => preferred_addressed_grant(home, state),
    }
}

pub(in crate::agent_network_local) fn attach_invited_peer(
    home: &Path,
    state: &mut State,
    network_id: &str,
    peer: &str,
    uaid: &str,
    expected_local: Option<&str>,
) -> Result<Option<String>, (u16, Value)> {
    let grant = routing_grant(home, state, network_id)
        .ok_or_else(|| failure(409, "broker_pairing_required"))?;
    if expected_local.is_some() && grant.relay_uaid.as_deref() != expected_local {
        return Err(failure(409, "network_reply_profile_mismatch"));
    }
    append_peer(state, network_id, peer, uaid, grant)
}

pub(super) fn append_peer(
    state: &mut State,
    network_id: &str,
    peer: &str,
    uaid: &str,
    grant: PairedGrant,
) -> Result<Option<String>, (u16, Value)> {
    let network = state
        .networks
        .iter_mut()
        .find(|network| network.network_id == network_id)
        .ok_or_else(|| failure(404, "network_not_found"))?;
    let route = network
        .membership_routing
        .get_or_insert_with(|| MembershipRouting {
            runtime_id: grant.runtime_id.clone(),
            recipients: Vec::new(),
        });
    if !valid_peer_address(&grant, uaid)
        || route.recipients.len() >= PEER_ROUTE_LIMIT
        || route
            .recipients
            .iter()
            .any(|recipient| recipient.recipient_key_id == peer || recipient.recipient_uaid == uaid)
    {
        return Err(failure(409, "network_membership_route_invalid"));
    }
    route.recipients.push(MembershipDestination {
        owner_questions: false,
        local_label: None,
        recipient_key_id: peer.to_owned(),
        recipient_uaid: uaid.to_owned(),
    });
    Ok(grant.relay_uaid.clone())
}

pub(super) fn configure(home: &Path, body: &Value) -> Reply {
    gate(home)?;
    let grant = load_grant(home, body)?;
    configure_enabled(home, body, &grant)
}

pub(in crate::agent_network_local::broker) fn configure_enabled(
    home: &Path,
    body: &Value,
    grant: &PairedGrant,
) -> Reply {
    let network_id = bounded_ascii(body.get("network_id"), 128)
        .ok_or_else(|| failure(400, "network_membership_route_invalid"))?;
    let mut recipients: Vec<MembershipDestination> = body
        .get("recipients")
        .and_then(|value| serde_json::from_value(value.clone()).ok())
        .filter(|routes: &Vec<MembershipDestination>| routes.len() <= PEER_ROUTE_LIMIT)
        .ok_or_else(|| failure(400, "network_membership_route_invalid"))?;
    let _lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    let network = state
        .networks
        .iter()
        .find(|network| network.network_id == network_id)
        .ok_or_else(|| failure(404, "network_not_found"))?;
    let signer = owner_signer(&state, network)?;
    let group = restore_group(&state, &network_id)?;
    let mut devices = std::collections::HashSet::new();
    let mut uaids = std::collections::HashSet::new();
    for recipient in &recipients {
        if recipient.owner_questions
            || recipient.local_label.is_some()
            || !group.contains_peer(recipient.recipient_key_id.as_bytes())
            || !valid_peer_address(grant, &recipient.recipient_uaid)
            || !devices.insert(&recipient.recipient_key_id)
            || !uaids.insert(&recipient.recipient_uaid)
        {
            return Err(failure(400, "network_membership_route_invalid"));
        }
    }
    if let Some(current) = network
        .membership_routing
        .as_ref()
        .filter(|route| route.uses_runtime(&grant.runtime_id))
    {
        for next in &mut recipients {
            if let Some(saved) = current.recipients.iter().find(|r| {
                r.recipient_key_id == next.recipient_key_id
                    && r.recipient_uaid == next.recipient_uaid
            }) {
                next.owner_questions = saved.owner_questions;
                next.local_label.clone_from(&saved.local_label);
            }
        }
    }
    let count = recipients.len();
    let dropped = reconcile_deliveries(
        &mut state.membership_outbox,
        network,
        &group,
        &grant.runtime_id,
        &recipients,
        &signer,
    )?;
    let network = state
        .networks
        .iter_mut()
        .find(|network| network.network_id == network_id)
        .ok_or_else(|| failure(404, "network_not_found"))?;
    network.membership_routing = (count != 0).then(|| MembershipRouting {
        runtime_id: grant.runtime_id.clone(),
        recipients,
    });
    save(home, &state).map_err(|code| failure(500, code))?;
    Ok(json!({"recipient_count":count,"discarded_pending":dropped}))
}

// Preserve queued epochs for the same confirmed recipient. A route moved to
// another sender needs a new transport ID because broker receipts bind the
// original ID to the original sender.
fn reconcile_deliveries(
    outbox: &mut Vec<PendingMembership>,
    network: &Network,
    group: &LocalMlsGroup,
    runtime_id: &str,
    recipients: &[MembershipDestination],
    signer: &Ed25519KeyPair,
) -> Result<usize, (u16, Value)> {
    let mut discarded = 0;
    // A removed device cannot appear in the new routes. Preserve its signed
    // chain on the original runtime without redirecting or renewing it.
    let preserve: Vec<_> = outbox
        .iter()
        .map(|entry| {
            entry.envelope.network_id != network.network_id
                || (!group.contains_peer(entry.envelope.recipient_key_id.as_bytes())
                    && pending_removal(network, entry, outbox, signer))
        })
        .collect();
    let mut entries = Vec::with_capacity(outbox.len());
    for (mut entry, keep) in std::mem::take(outbox).into_iter().zip(preserve) {
        if keep {
            entries.push(entry);
            continue;
        }
        if entry.envelope.epoch == 0 && !not_expired(&entry.envelope.expires_at) {
            continue;
        }
        if !recipients.iter().any(|recipient| {
            recipient.recipient_key_id == entry.envelope.recipient_key_id
                && recipient.recipient_uaid == entry.recipient_uaid
        }) {
            discarded += usize::from(!entry.acknowledged);
            continue;
        }
        if entry.runtime_id != runtime_id {
            entry.runtime_id = runtime_id.to_owned();
            if !entry.acknowledged {
                refresh_envelope(&mut entry.envelope, signer)?;
                entry.last_attempt = None;
            }
        }
        entries.push(entry);
    }
    *outbox = entries;
    Ok(discarded)
}

fn signed_membership(
    network: &Network,
    entry: &PendingMembership,
    signer: &Ed25519KeyPair,
) -> bool {
    let envelope = &entry.envelope;
    !entry.acknowledged
        && envelope.network_id == network.network_id
        && envelope.conversation_id.as_deref()
            == Some(agent_network_transport::MEMBERSHIP_CONVERSATION_ID)
        && not_expired(&envelope.expires_at)
        && envelope.signature
            == base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(signer.sign(&envelope_signing_bytes(envelope)).as_ref())
}

// MLS must process queued epochs in order. A removed peer may receive only
// original, unexpired membership traffic through its signed final commit.
pub(super) fn pending_removal(
    network: &Network,
    entry: &PendingMembership,
    outbox: &[PendingMembership],
    signer: &Ed25519KeyPair,
) -> bool {
    entry.envelope.epoch != 0
        && signed_membership(network, entry, signer)
        && outbox.iter().any(|last| {
            last.runtime_id == entry.runtime_id
                && last.recipient_uaid == entry.recipient_uaid
                && last.envelope.recipient_key_id == entry.envelope.recipient_key_id
                && last.envelope.epoch >= entry.envelope.epoch
                && network.mls_removal_receipts.iter().any(|receipt| {
                    receipt.committed_epoch == last.envelope.epoch
                        && receipt.commit == last.envelope.ciphertext
                })
                && signed_membership(network, last, signer)
        })
}

pub(in crate::agent_network_local) fn queue_configured_membership(
    state: &mut State,
    network_id: &str,
    group: &LocalMlsGroup,
    ciphertext: &str,
    signer: &Ed25519KeyPair,
    removed_peer: Option<&[u8]>,
) -> Result<bool, (u16, Value)> {
    let network = state
        .networks
        .iter()
        .find(|network| network.network_id == network_id)
        .ok_or_else(|| failure(404, "network_not_found"))?;
    state.membership_outbox.retain(|entry| {
        entry.envelope.network_id != network_id
            || group.contains_peer(entry.envelope.recipient_key_id.as_bytes())
            || (entry.envelope.epoch != 0 && signed_membership(network, entry, signer))
    });
    let Some(mut routing) = network.membership_routing.clone() else {
        return Ok(false);
    };
    let wire = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(ciphertext)
        .map_err(|_| failure(409, "network_mls_state_invalid"))?;
    if private_commit_epoch(&wire, network_id.as_bytes()) != Some(group.current_epoch()) {
        return Err(failure(409, "network_mls_state_invalid"));
    }
    let final_route = routing
        .recipients
        .iter()
        .find(|recipient| {
            Some(recipient.recipient_key_id.as_bytes()) == removed_peer
                && !group.contains_peer(recipient.recipient_key_id.as_bytes())
        })
        .cloned();
    routing
        .recipients
        .retain(|recipient| group.contains_peer(recipient.recipient_key_id.as_bytes()));
    if let Some(network) = state
        .networks
        .iter_mut()
        .find(|network| network.network_id == network_id)
    {
        network.membership_routing = (!routing.recipients.is_empty()).then(|| routing.clone());
    }
    if routing.recipients.is_empty() && final_route.is_none() {
        return Ok(false);
    }
    let unacknowledged = state
        .membership_outbox
        .iter()
        .filter(|entry| !entry.acknowledged)
        .count();
    if unacknowledged + routing.recipients.len() > OUTBOX_LIMIT {
        // Membership changes are local operations. Their signed update is
        // still retained for manual delivery if the relay has no space.
        return Ok(false);
    }
    let commit = RetainedCommit {
        invite_deadline: None,
        network_id,
        epoch: group.current_epoch(),
        ciphertext,
        signer,
    };
    for recipient in &routing.recipients {
        append_delivery(state, &routing.runtime_id, recipient, &commit)?;
    }
    if let Some(recipient) = final_route {
        if unacknowledged + routing.recipients.len() >= OUTBOX_LIMIT {
            return Ok(false);
        }
        append_delivery(state, &routing.runtime_id, &recipient, &commit)?;
    }
    Ok(true)
}
