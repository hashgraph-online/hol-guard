use super::*;

impl Engine {
    // Keep only references in the receiving session. Recheck both grants and the
    // approved revision on every delivery. No files, snapshots or authority cross.
    #[cfg(feature = "agent_network_mls")]
    pub(super) fn reviewed_cluster_note(
        &mut self,
        runtime: &mut VerifiedRuntime,
        handoff: &crate::context_assistance_agents::Handoff,
    ) -> Result<(String, Value), RuntimeError> {
        for id in [&handoff.scope_id, &handoff.target_scope_id] {
            let scope = self.scopes.get_mut(id).ok_or(RuntimeError::ScopeDenied)?;
            policy_current(&self.home, scope, runtime)?;
            current_sources(scope)?;
            if !scope.graph.access().read || !scope.graph.can_admit_network_context(runtime) {
                return Err(RuntimeError::ScopeDenied);
            }
        }
        let source = &self.scopes[&handoff.scope_id];
        let target = &self.scopes[&handoff.target_scope_id];
        if source.root.path() != target.root.path()
            || source.app == target.app
            || source.app != handoff.apps[0]
            || target.app != handoff.apps[1]
        {
            return Err(RuntimeError::ScopeDenied);
        }
        let detail = source
            .graph
            .proposal_detail(runtime, &handoff.proposal_id)?;
        check_basis(source, &detail)?;
        let (owner, text) = source.graph.reviewed_note(runtime, handoff)?;
        self.agents.handoff(owner, &handoff.scope_id)?;
        if (!handoff.sender_session.is_empty() && handoff.sender_session != owner)
            || !handoff.current(&self.home)
        {
            return Err(RuntimeError::ScopeDenied);
        }
        Ok((
            owner.to_owned(),
            json!({"data_role":true,"approval_grant":false,"from_app":source.app,"note_id":handoff.note_id,"text":text}),
        ))
    }

    pub(super) fn proposal_request(
        &mut self,
        runtime: &mut VerifiedRuntime,
        request: Request,
    ) -> Result<Value, RuntimeError> {
        let id = match &request {
            Request::Proposals { scope_id }
            | Request::Proposal { scope_id, .. }
            | Request::AdmitProposal { scope_id, .. }
            | Request::RejectProposal { scope_id, .. }
            | Request::ClearNotes { scope_id } => scope_id.clone(),
            _ => return Err(RuntimeError::RequestInvalid),
        };
        let scope = self.scopes.get_mut(&id).ok_or(RuntimeError::ScopeDenied)?;
        policy_current(&self.home, scope, runtime)?;
        if !scope.graph.is_shared() || !scope.graph.access().read {
            return Err(RuntimeError::ScopeDenied);
        }
        if matches!(request, Request::ClearNotes { .. }) {
            let scope = self.reset_scope(runtime, &id, None)?;
            return Ok(json!({"scope":scope,"cleared_notes":true,"data_role":true}));
        }
        let result = match request {
            Request::Proposals { .. } => {
                json!({"scope":metadata(&id,scope),"proposals":scope.graph.proposals(runtime)?,"data_role":true})
            }
            Request::Proposal { proposal_id, .. } => {
                let mut detail = scope.graph.proposal_detail(runtime, &proposal_id)?;
                let before = proposal_source_states(scope, &detail)?;
                policy_current(&self.home, scope, runtime)?;
                let states = proposal_source_states(scope, &detail)?;
                if before != states {
                    return Err(RuntimeError::ContextStale);
                }
                let available = !states.iter().any(|state| state["state"] == "unavailable");
                #[cfg(feature = "agent_network_mls")]
                if detail.get("approved_addition_id").is_some()
                    && (states.iter().any(|state| state["state"] != "unchanged")
                        || !crate::guard_config_load::network_alpha_eligible()
                        || !crate::guard_config_load::agent_networks_enabled(&self.home))
                {
                    if let Some(fields) = detail.as_object_mut() {
                        fields.remove("approved_addition_id");
                    }
                }
                if !available {
                    detail["documents"] = Value::Null;
                    detail["current_documents"] = Value::Null;
                }
                detail["source_access"] = json!(if available {
                    "available"
                } else {
                    "unavailable"
                });
                detail["source_states"] = json!(states);
                json!({"scope":metadata(&id,scope),"proposal":detail,"data_role":true})
            }
            Request::AdmitProposal { proposal_id, .. } => {
                current_sources(scope)?;
                let detail = scope.graph.proposal_detail(runtime, &proposal_id)?;
                check_basis(scope, &detail)?;
                let result = scope.graph.decide_proposal(runtime, &proposal_id, true)?;
                scope.clear_contexts();
                current_sources(scope)?;
                result
            }
            Request::RejectProposal { proposal_id, .. } => {
                scope.graph.decide_proposal(runtime, &proposal_id, false)?
            }
            _ => return Err(RuntimeError::RequestInvalid),
        };
        policy_current(&self.home, scope, runtime)?;
        Ok(result)
    }
}

fn check_basis<'a>(
    scope: &Scope,
    detail: &'a Value,
) -> Result<&'a serde_json::Map<String, Value>, RuntimeError> {
    let basis = detail["basis"]
        .as_object()
        .ok_or(RuntimeError::ContextStale)?;
    let permitted = allowed(&scope.sources, &scope.policy);
    if !basis_allowed(basis, &permitted, scope.graph.reviewed_sources()) {
        return Err(RuntimeError::ScopeDenied);
    }
    Ok(basis)
}

fn basis_allowed(
    basis: &serde_json::Map<String, Value>,
    permitted: &BTreeSet<String>,
    reviewed: Option<&BTreeSet<String>>,
) -> bool {
    basis
        .keys()
        .all(|id| permitted.contains(id) || reviewed.is_some_and(|set| set.contains(id)))
}

#[cfg(test)]
#[test]
fn proposal_requires_every_reviewed_source_in_the_current_scope() {
    let local = BTreeSet::from(["guard:policy".to_string()]);
    let reviewed = BTreeSet::from(["network:one".to_string()]);
    let basis = json!({"guard:policy":{}, "network:one":{}});
    let basis = basis.as_object().unwrap();
    assert!(basis_allowed(basis, &local, Some(&reviewed)));
    assert!(!basis_allowed(basis, &local, None));
    assert!(!basis_allowed(
        basis,
        &local,
        Some(&BTreeSet::from(["network:two".to_string()]))
    ));
    assert!(!basis_allowed(basis, &BTreeSet::new(), Some(&reviewed)));
}

fn proposal_source_states(scope: &Scope, detail: &Value) -> Result<Vec<Value>, RuntimeError> {
    let basis = check_basis(scope, detail)?;
    scope.sources.values().filter(|s|basis.contains_key(&s.source_id)).map(|source| {
        let current=scope.root.read(&source.relative_path).ok().map(|f|f.sha256);
        Ok(json!({"source_id":source.source_id,"path":source.relative_path,"current_sha256":current,
            "state":if current.as_ref()==Some(&source.sha256){"unchanged"}else if current.is_some(){"changed"}else{"unavailable"}}))
    }).collect()
}
