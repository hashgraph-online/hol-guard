use super::*;

pub(crate) fn list_context(home: &Path) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let state = match load_current_context(home) {
        Ok(state) => state,
        Err(answer) => return answer,
    };
    let items: Vec<_> = state
        .context_proposals
        .iter()
        .filter(|p| !agents::private_peer(&p.package))
        .map(proposal_metadata)
        .collect();
    (200, json!({"items":items,"plaintext":false}))
}

pub(in crate::agent_network_local) fn proposal_metadata(proposal: &ContextProposal) -> Value {
    let package = &proposal.package;
    json!({
        "package":{
            "package_id":package.package_id,"source_digest":package.source_digest,
            "revision":package.revision,"disclosure_class":package.disclosure_class,
            "expires_at":package.expires_at,
        },
        "state":proposal.state,
        "cigar_scope_id":proposal.cigar_scope_id,
        "contains_local_evidence":proposal.content_key.is_some(),
        "verified_source":proposal.verified_source.as_ref().map(|source| json!({
            "network_id":source.network_id,"sender_key_id":source.sender_key_id,
            "ciphertext_digest":source.ciphertext_digest,
        })),
    })
}
