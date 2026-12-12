//! A reviewed MLS document can propose work. It cannot name a local run,
//! select a workspace, provide task text or authorize execution.
use super::*;
use guard_contracts::AgentNetworkWorkRequestV1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::agent_network_local) struct Origin {
    network_id: String,
    sender_key_id: String,
    epoch: u64,
    package_id: String,
    scope_id: String,
    source_digest: String,
}

#[cfg(feature = "agent_network_mls")]
impl Origin {
    pub(super) fn network_id(&self) -> &str {
        &self.network_id
    }

    pub(in crate::agent_network_local) fn current(&self, state: &State, scope: &str) -> bool {
        use crate::agent_network_local::{
            context::context_is_current, mls_lifecycle::restore_group,
        };
        !state.recovery.required
            && scope == self.scope_id
            && state.context_proposals.iter().any(|proposal| {
                proposal.state == "admitted"
                    && proposal.cigar_source_installed
                    && proposal.cigar_scope_id.as_deref() == Some(scope)
                    && proposal.package.package_id == self.package_id
                    && proposal.package.source_digest == self.source_digest
                    && context_is_current(&proposal.package, chrono::Utc::now())
                    && proposal.verified_source.as_ref().is_some_and(|source| {
                        source.network_id == self.network_id
                            && source.sender_key_id == self.sender_key_id
                    })
            })
            && restore_group(state, &self.network_id).is_ok_and(|group| {
                group.require_active().is_ok()
                    && group.current_epoch() == self.epoch
                    && group.contains_peer(self.sender_key_id.as_bytes())
            })
    }
}

pub(super) fn pending(request: AgentNetworkWorkRequestV1, origin: Option<Origin>) -> WorkRecord {
    let timestamp = now();
    WorkRecord {
        request,
        origin,
        state: "awaiting_approval".into(),
        approval_digest: None,
        approved_effect: None,
        handoff_digest: None,
        dispatch_key: None,
        executor: None,
        control: None,
        result_digest: None,
        created_at: timestamp.clone(),
        updated_at: timestamp,
    }
}

#[cfg(feature = "agent_network_mls")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    epoch: u64,
    request: AgentNetworkWorkRequestV1,
}

#[cfg(feature = "agent_network_mls")]
fn parse_offer(
    documents: &[guard_context_assistance::ContextDocument],
    package_id: &str,
) -> Option<Offer> {
    let [document] = documents else { return None };
    let offer: Offer = serde_json::from_str(&document.text).ok()?;
    offer.request.validate().ok()?;
    (document.start_line == 1
        && offer.request.work_id == package_id
        && package_id.len() == 32
        && package_id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
    .then_some(offer)
}

#[cfg(feature = "agent_network_mls")]
pub(in crate::agent_network_local) fn offer_deadline(
    documents: &[guard_context_assistance::ContextDocument],
    package_id: &str,
    epoch: u64,
) -> Option<String> {
    let offer = parse_offer(documents, package_id)?;
    (offer.epoch == epoch).then_some(offer.request.deadline_at)
}

#[cfg(feature = "agent_network_mls")]
pub(in crate::agent_network_local) fn reviewed_request(
    state: &State,
    proposal: &ContextProposal,
    source: &VerifiedContextSource,
    scope_id: &str,
    documents: Option<&[guard_context_assistance::ContextDocument]>,
) -> Result<Option<WorkRecord>, guard_context_assistance::RuntimeError> {
    use guard_context_assistance::RuntimeError::{ContextConflict, ContextStale, RequestInvalid};
    let package = &proposal.package;
    if package.disclosure_class != "work-request-v1" {
        return Ok(None);
    }
    if source.relay_envelope_digest.is_none() || state.work.len() >= 1000 {
        return Err(ContextConflict);
    }
    let Offer { epoch, mut request } =
        parse_offer(documents.ok_or(RequestInvalid)?, &package.package_id).ok_or(RequestInvalid)?;
    let deadline =
        chrono::DateTime::parse_from_rfc3339(&request.deadline_at).map_err(|_| RequestInvalid)?;
    let expiry =
        chrono::DateTime::parse_from_rfc3339(&package.expires_at).map_err(|_| RequestInvalid)?;
    let group = super::super::mls_lifecycle::restore_group(state, &source.network_id)
        .map_err(|_| ContextStale)?;
    if deadline <= chrono::Utc::now()
        || deadline > expiry
        || epoch != group.current_epoch()
        || group.require_active().is_err()
        || !group.contains_peer(source.sender_key_id.as_bytes())
    {
        return Err(ContextStale);
    }
    let key = serde_json::to_vec(&(
        "guard-peer-work/v1",
        &source.network_id,
        &source.sender_key_id,
        &package.package_id,
    ))
    .map_err(|_| RequestInvalid)?;
    request.work_id = format!("peer-{}", hex::encode(Sha256::digest(key)));
    if state
        .work
        .iter()
        .any(|item| item.request.work_id == request.work_id)
    {
        return Err(ContextConflict);
    }
    Ok(Some(pending(
        request,
        Some(Origin {
            network_id: source.network_id.clone(),
            sender_key_id: source.sender_key_id.clone(),
            epoch,
            package_id: package.package_id.clone(),
            scope_id: scope_id.into(),
            source_digest: package.source_digest.clone(),
        }),
    )))
}
