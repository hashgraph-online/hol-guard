//! Workspace-specific consent, review and revalidation for received evidence.
use super::context::context_is_current;
use super::core::{gate, load, save};
use super::mls_lifecycle::restore_group;
use super::*;

fn context_source_is_current(
    state: &State,
    proposal: &ContextProposal,
    source: &VerifiedContextSource,
) -> bool {
    !state.recovery.required
        && context_is_current(&proposal.package, chrono::Utc::now())
        && restore_group(state, &source.network_id).is_ok_and(|group| {
            group.require_active().is_ok() && group.contains_peer(source.sender_key_id.as_bytes())
        })
}

pub(super) fn preview_verified_context(state: &State, package_id: &str) -> (u16, Value) {
    let Some(proposal) = state
        .context_proposals
        .iter()
        .find(|proposal| proposal.package.package_id == package_id)
    else {
        return (404, json!({"error":"not_found"}));
    };
    let (Some(source), Some(key)) = (&proposal.verified_source, &proposal.content_key) else {
        return (404, json!({"error":"not_found"}));
    };
    if proposal.state != "quarantined" || !context_source_is_current(state, proposal, source) {
        return (409, json!({"error":"context_not_current"}));
    }
    match super::context_documents::open_documents(
        &source.network_id,
        &state.device_key_id,
        &proposal.package,
        key,
    ) {
        Ok((documents, sender)) => {
            match super::work::reviewed_request(state, proposal, source, "", Some(&documents)) {
                Ok(None) => (
                    200,
                    json!({"package_id":package_id,"ciphertext_digest":source.ciphertext_digest,"documents":documents,"sender":sender}),
                ),
                Ok(Some(work)) => (
                    200,
                    json!({
                        "package_id":package_id,"ciphertext_digest":source.ciphertext_digest,"documents":[],"sender":sender,"work":{
                            "mode":work.request.mode,"budget_units":work.request.budget_units,
                            "deadline_at":work.request.deadline_at,
                            "capability_pack_digest":work.request.capability_pack_digest,
                            "source_digest":proposal.package.source_digest,
                            "sender_key_id":source.sender_key_id,"network_id":source.network_id,
                        }
                    }),
                ),
                Err(_) => (409, json!({"error":"work_request_unavailable"})),
            }
        }
        Err(_) => (409, json!({"error":"context_not_current"})),
    }
}

/// The authenticated workspace actor supplies the persistent CIGAR sink.
pub(crate) struct CigarNetworkContextAdmission {
    pub(crate) package: Value,
    pub(crate) eligible: bool,
    pub(crate) documents: Option<(String, Vec<guard_context_assistance::ContextDocument>)>,
    pub(crate) existing_source: Option<(String, String)>,
}

pub(crate) struct ReviewedNetworkSource {
    pub(crate) reply_order: Option<usize>,
    pub(crate) note_network: Option<String>,
    pub(crate) package_id: String,
    pub(crate) source_digest: String,
}

pub(crate) fn reviewed_workspace_sources(
    home: &Path,
    workspace_id: &str,
) -> std::collections::BTreeMap<String, ReviewedNetworkSource> {
    if gate(home).is_err() {
        return Default::default();
    }
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let state = load(home);
    reviewed_sources(&state, workspace_id)
}

pub(super) fn reviewed_sources(
    state: &State,
    workspace_id: &str,
) -> std::collections::BTreeMap<String, ReviewedNetworkSource> {
    state
        .context_proposals
        .iter()
        .enumerate()
        .filter_map(|(position, proposal)| {
            let source = proposal.verified_source.as_ref()?;
            (proposal.state == "admitted"
                && proposal.cigar_source_installed
                && proposal.cigar_scope_id.as_deref() == Some(workspace_id)
                && context_source_is_current(state, proposal, source))
            .then(|| {
                (
                    super::context_documents::workspace_source(
                        &source.network_id,
                        &proposal.package.package_id,
                    ),
                    ReviewedNetworkSource {
                        reply_order: (proposal.package.disclosure_class == "answer-v1")
                            .then_some(position),
                        note_network: (matches!(
                            proposal.package.disclosure_class.as_str(),
                            "summary" | "project" | "answer-v1"
                        ))
                        .then(|| source.network_id.clone()),
                        package_id: proposal.package.package_id.clone(),
                        source_digest: proposal.package.source_digest.clone(),
                    },
                )
            })
        })
        .collect()
}

pub(crate) fn admit_verified_context(
    home: &Path,
    package_id: &str,
    ciphertext_digest: &str,
    scope_id: &str,
    dashboard_project: bool,
    admit: impl FnOnce(
        CigarNetworkContextAdmission,
    ) -> Result<(), guard_context_assistance::RuntimeError>,
) -> Result<Value, guard_context_assistance::RuntimeError> {
    gate(home).map_err(|_| guard_context_assistance::RuntimeError::ScopeDenied)?;
    admit_to_scope(
        home,
        package_id,
        ciphertext_digest,
        scope_id,
        dashboard_project,
        admit,
    )
}

#[cfg(test)]
pub(super) fn admit_verified_context_enabled(
    home: &Path,
    package_id: &str,
    ciphertext_digest: &str,
    scope_id: &str,
    admit: impl FnOnce(
        CigarNetworkContextAdmission,
    ) -> Result<(), guard_context_assistance::RuntimeError>,
) -> Result<Value, guard_context_assistance::RuntimeError> {
    admit_to_scope(home, package_id, ciphertext_digest, scope_id, true, admit)
}

fn admit_to_scope(
    home: &Path,
    package_id: &str,
    ciphertext_digest: &str,
    scope_id: &str,
    dashboard_project: bool,
    admit: impl FnOnce(
        CigarNetworkContextAdmission,
    ) -> Result<(), guard_context_assistance::RuntimeError>,
) -> Result<Value, guard_context_assistance::RuntimeError> {
    use guard_context_assistance::RuntimeError;

    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    let response = || json!({"package_id":package_id,"state":"admitted"});
    let Some(index) = state
        .context_proposals
        .iter()
        .position(|proposal| proposal.package.package_id == package_id)
    else {
        if state.context_receipts.iter().any(|receipt| {
            receipt.package_id == package_id
                && receipt.source.ciphertext_digest == ciphertext_digest
                && receipt.state == "admitted"
                && receipt.cigar_scope_id.as_deref() == Some(scope_id)
        }) {
            return Ok(response());
        }
        return Err(RuntimeError::ScopeDenied);
    };
    let proposal = &state.context_proposals[index];
    // A routing permission is never project knowledge.
    if agents::private_peer(&proposal.package)
        || proposal.package.disclosure_class == "peer-review-v1"
    {
        return Err(RuntimeError::ScopeDenied);
    }
    // Work can only run from a dashboard project. Never bind it irreversibly
    // to an app's notes, even when both point at the same folder.
    if !dashboard_project && proposal.package.disclosure_class == "work-request-v1" {
        return Err(RuntimeError::ScopeDenied);
    }
    let source = proposal
        .verified_source
        .as_ref()
        .ok_or(RuntimeError::ScopeDenied)?;
    // Package IDs can be reused after expiry. Check the reviewed delivery under the state lock.
    if source.ciphertext_digest != ciphertext_digest {
        return Err(RuntimeError::ContextStale);
    }
    if let Some(bound) = proposal.cigar_scope_id.as_deref() {
        if bound != scope_id {
            return Err(RuntimeError::ContextConflict);
        }
        if proposal.state == "admitted" {
            if proposal.cigar_source_installed
                && context_is_current(&proposal.package, chrono::Utc::now())
            {
                if !context_source_is_current(&state, proposal, source) {
                    return Err(RuntimeError::ContextStale);
                }
                admit(CigarNetworkContextAdmission {
                    package: Value::Null,
                    eligible: true,
                    documents: None,
                    existing_source: Some((
                        super::context_documents::workspace_source(&source.network_id, package_id),
                        proposal.package.source_digest.clone(),
                    )),
                })?;
            }
            return Ok(response());
        }
    }
    if proposal.state != "quarantined" || state.recovery.required {
        return Err(RuntimeError::ContextConflict);
    }
    let eligible = context_source_is_current(&state, proposal, source);
    if !context_is_current(&proposal.package, chrono::Utc::now())
        || (!eligible && (proposal.cigar_scope_id.is_none() || proposal.content_key.is_some()))
    {
        return Err(RuntimeError::ContextStale);
    }
    let documents = proposal
        .content_key
        .as_ref()
        .map(|key| {
            let (documents, _) = super::context_documents::open_documents(
                &source.network_id,
                &state.device_key_id,
                &proposal.package,
                key,
            )
            .map_err(|_| RuntimeError::RequestInvalid)?;
            Ok::<_, RuntimeError>((
                super::context_documents::workspace_source(&source.network_id, package_id),
                documents,
            ))
        })
        .transpose()?;
    let work = super::work::reviewed_request(
        &state,
        proposal,
        source,
        scope_id,
        documents.as_ref().map(|(_, docs)| docs.as_slice()),
    )?;
    let mut package =
        serde_json::to_value(&proposal.package).map_err(|_| RuntimeError::RequestInvalid)?;
    package["network_id"] = json!(source.network_id);
    // Commit the destination first. If either process exits during admission,
    // the retry can only reconcile this package in the same workspace.
    state.context_proposals[index].cigar_scope_id = Some(scope_id.into());
    save(home, &state).map_err(|_| RuntimeError::StorageOutcomeUnknown)?;
    let installed = documents.is_some();
    admit(CigarNetworkContextAdmission {
        package,
        eligible,
        documents,
        existing_source: None,
    })?;
    state.context_proposals[index].state = "admitted".into();
    state.context_proposals[index].cigar_source_installed = installed;
    state.context_proposals[index].content_key = None;
    if let Some(work) = work {
        state.work.push(work);
    }
    super::delivery::audit_event(&mut state, "context_review", ciphertext_digest, "admitted");
    save(home, &state).map_err(|_| RuntimeError::StorageOutcomeUnknown)?;
    Ok(response())
}
