//! Actor-owned workspace grants. Only folders picked in the dashboard come
//! back after a restart, picked again by path; saved evidence never restores
//! a grant. Operator choices select sources;
//! agent-facing consumers must bind a native caller to an existing app grant.
use crate::context_assistance_notifications::{Epoch, Notifications, ReceiptFact};
use backend::{Backend, Context, NotesAccess};
use guard_context_assistance::{
    AdmittedFile, ContextAssistanceConfig, ContextDocument, RuntimeError, SourceRoot,
    VerifiedRuntime,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;

#[path = "context_assistance_backend.rs"]
mod backend;
#[path = "context_assistance_engine_grants.rs"]
mod grants;
#[path = "context_assistance_engine_proposals.rs"]
mod proposals;
#[path = "context_assistance_engine_upgrade.rs"]
mod upgrade;
pub(crate) use upgrade::UpgradeBoundary;

#[path = "context_assistance_engine_actions.rs"]
mod actions;
#[path = "context_assistance_engine_agents.rs"]
mod agents;
#[path = "context_assistance_engine_cache.rs"]
mod cache;
#[path = "context_assistance_engine_policy.rs"]
mod policy;
#[path = "context_assistance_engine_prompt.rs"]
mod prompt;
use policy::{allowed, current_sources, effective, policy_current, policy_document, revision};
pub(crate) use prompt::{
    definition, opened, picked_paths, project_context_on, prose, quick_excerpts, screened_texts,
    withheld_texts, written_name, PickedExcerpt,
};
#[cfg(target_os = "macos")]
#[path = "context_assistance_engine_execution.rs"]
mod execution;
#[path = "context_assistance_engine_history.rs"]
mod history;
#[path = "context_assistance_engine_picked.rs"]
mod picked;
#[path = "context_assistance_engine_receipts.rs"]
mod receipts;
#[cfg(target_os = "macos")]
pub(crate) use execution::Lane as ExecutionLane;

#[path = "context_assistance_engine_request.rs"]
mod request;
pub(crate) use request::Request;
#[cfg(feature = "agent_network_mls")]
#[path = "context_assistance_engine_network_work.rs"]
mod network_work;

struct Scope {
    root: SourceRoot,
    app: String,
    policy: ContextAssistanceConfig,
    revision: String,
    graph: Backend,
    sources: BTreeMap<String, AdmittedFile>,
    contexts: BTreeMap<String, Context>,
    agent_contexts: BTreeMap<String, BTreeMap<String, Context>>,
    action_context: Option<actions::ActionContext>,
    #[cfg(feature = "agent_network_mls")]
    network_review: Option<network_work::Candidate>,
    history: crate::context_assistance_history::History,
    revoked: bool,
    epoch: guard_context_assistance::ContextEpoch,
    receipts: VecDeque<ReceiptFact>,
    receipts_dropped: u64,
}

impl Scope {
    fn context_count(&self) -> usize {
        #[cfg(feature = "agent_network_mls")]
        let network = usize::from(self.network_review.is_some());
        #[cfg(not(feature = "agent_network_mls"))]
        let network = 0;
        self.contexts.len()
            + network
            + usize::from(self.action_context.is_some())
            + self
                .agent_contexts
                .values()
                .map(BTreeMap::len)
                .sum::<usize>()
    }
    fn clear_contexts(&mut self) {
        self.epoch.invalidate();
        self.contexts.clear();
        self.action_context = None;
        #[cfg(feature = "agent_network_mls")]
        {
            self.network_review = None;
        }
        self.agent_contexts.clear();
    }
    fn reserve_context(&mut self) {
        if self.context_count() >= 8 {
            self.clear_contexts();
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
#[path = "context_assistance_engine_cleanup_test.rs"]
mod cleanup_test;

pub(crate) struct Engine {
    #[cfg(all(test, target_os = "macos"))]
    pub(crate) cleanup_test: cleanup_test::Hook,
    home: PathBuf,
    runtime_id: String,
    storage_mode: guard_context_assistance::StorageMode,
    retention_hours: u32,
    limits: guard_context_assistance::Limits,
    scopes: BTreeMap<String, Scope>,
    auto: prompt::AutoScopes,
    notifications: Option<Arc<Notifications>>,
    receipt_epoch: Epoch,
    agents: crate::context_assistance_agents::Sessions,
    #[cfg(target_os = "macos")]
    execution_lane: Option<execution::Lane>,
    cache: Option<guard_context_assistance::EvidenceCache>,
    /// Dashboard picks to keep; `None` until this worker restored them.
    picked: Option<picked::Picks>,
    producer: Option<guard_context_assistance::EvidenceUpgradeProducer>,
    data_generation: Option<Arc<guard_context_assistance::PreparedEvidenceGeneration>>,
}

impl Engine {
    fn expire_notes(&mut self, runtime: &mut VerifiedRuntime) -> Result<(), RuntimeError> {
        crate::policy_store::context_assistance_registry::switching::DataRemoval::check_clear(
            &self.home,
        )?;
        let live = self.agents.sweep(std::time::Instant::now());
        for scope in self.scopes.values_mut().filter(|s| !s.revoked) {
            if scope.graph.expire_cache(runtime)? {
                scope.revoked = true;
                scope.clear_contexts();
                scope.history.clear();
                scope.sources.clear();
                scope.receipts.clear();
                continue;
            }
            scope.history.expire(scope.policy.storage.retention_hours);
            scope.graph.prune_agents(runtime, &live)?;
            scope.agent_contexts.retain(|id, _| live.contains(id));
            if scope.graph.expire_notes(runtime)? {
                scope.clear_contexts();
                scope.history.clear();
            }
        }
        // Prune after proposal owners and revisions expire. A stale offer would
        // advertise a dead tool and prevent the recipient receiving a new note.
        #[cfg(feature = "agent_network_mls")]
        self.agents.retain_shares(|grant| {
            live.contains(&grant.sender_session)
                && self
                    .scopes
                    .get(&grant.scope_id)
                    .is_some_and(|source| !source.revoked && source.graph.owns_revision(grant))
        });
        self.sweep_saved()?;
        Ok(())
    }
    /// True while a hand-picked project grant would be lost if this worker
    /// retired. Automatic prompt scopes are rebuilt on the next prompt.
    pub(crate) fn holds_scopes(&self) -> bool {
        (self.scopes.iter()).any(|(id, scope)| !scope.revoked && !self.auto.contains(id))
    }
    pub(crate) fn maintenance(
        runtime: &mut VerifiedRuntime,
        engine: &mut Self,
    ) -> Result<(), RuntimeError> {
        engine.expire_notes(runtime)?;
        engine.restore_picked(runtime);
        engine.publish_hands();
        #[cfg(feature = "agent_network_mls")]
        engine.expire_network_reviews();
        #[cfg(target_os = "macos")]
        engine.maintain_execution_lane(runtime)?;
        Ok(())
    }
    pub(crate) fn new(
        home: PathBuf,
        config: &ContextAssistanceConfig,
        notifications: Option<Arc<Notifications>>,
    ) -> Self {
        Self {
            #[cfg(all(test, target_os = "macos"))]
            cleanup_test: Default::default(),
            home,
            runtime_id: config.runtime_id.clone(),
            storage_mode: config.storage.mode,
            retention_hours: config.storage.retention_hours,
            limits: config.limits.clone(),
            scopes: BTreeMap::new(),
            auto: Default::default(),
            notifications,
            receipt_epoch: Epoch::default(),
            agents: Default::default(),
            #[cfg(target_os = "macos")]
            execution_lane: None,
            cache: None,
            picked: None,
            producer: None,
            data_generation: None,
        }
    }

    pub(crate) fn execute(
        &mut self,
        runtime: &mut VerifiedRuntime,
        request: Request,
    ) -> Result<Value, RuntimeError> {
        let result = self.handle(runtime, request);
        self.publish_hands();
        result
    }

    fn handle(
        &mut self,
        runtime: &mut VerifiedRuntime,
        request: Request,
    ) -> Result<Value, RuntimeError> {
        if !matches!(&request, Request::Clear | Request::ForgetSaved) {
            self.restore_picked(runtime);
            self.expire_notes(runtime)?;
        }
        let reads = matches!(
            &request,
            Request::Compile { .. } | Request::Explain { .. } | Request::List
        );
        let read_scope = match &request {
            Request::Compile { scope_id, .. } | Request::Explain { scope_id, .. } => {
                Some(scope_id.clone())
            }
            _ => None,
        };
        if reads {
            self.drain_receipts(runtime)?;
        }
        let result = match request {
            Request::ListAgents => {
                Ok(json!({"agent_sessions":self.agents.metadata(std::time::Instant::now())}))
            }
            Request::Data
            | Request::ForgetHistory
            | Request::History { .. }
            | Request::HistoryDetail { .. } => self.history_request(runtime, request),
            Request::Proposals { .. }
            | Request::Proposal { .. }
            | Request::AdmitProposal { .. }
            | Request::RejectProposal { .. }
            | Request::ClearNotes { .. } => self.proposal_request(runtime, request),
            #[cfg(feature = "agent_network_mls")]
            Request::ShareClusterNote {
                session_id,
                mut handoff,
            } => {
                handoff.epoch = crate::agent_network_local::network_epoch(&self.home)
                    .map_err(|_| RuntimeError::ScopeDenied)?;
                let app = |id: &str| {
                    self.scopes
                        .get(id)
                        .map(|scope| scope.app.clone())
                        .ok_or(RuntimeError::ScopeDenied)
                };
                handoff.apps = [app(&handoff.scope_id)?, app(&handoff.target_scope_id)?];
                handoff.registrations = crate::agent_network_local::local_app_ids(
                    &self.home,
                    &handoff.network_id,
                    &handoff.device_ref,
                    &[&handoff.apps[0], &handoff.apps[1]],
                )
                .ok_or(RuntimeError::ScopeDenied)?;
                handoff.sender_session = self.reviewed_cluster_note(runtime, &handoff)?.0;
                let slot = self.agents.handoff(&session_id, &handoff.target_scope_id)?;
                if slot
                    .as_ref()
                    .is_some_and(|pending| pending.current(&self.home))
                {
                    return Err(RuntimeError::ContextConflict);
                }
                let mut nonce = [0; 16];
                getrandom::fill(&mut nonce).map_err(|_| RuntimeError::ResourceLimit)?;
                handoff.share_id = hex::encode(nonce);
                let result = json!({"session_id":session_id,"share_id":handoff.share_id,
                    "available":true,"approval_grant":false});
                *slot = Some(handoff);
                Ok(result)
            }
            #[cfg(feature = "agent_network_mls")]
            Request::PendingClusterShares {
                network_id,
                device_ref,
                scope_id,
                proposal_id,
                note_id,
            } => {
                let shares: Vec<_> = self
                    .agents
                    .pending_shares()
                    .filter(|(_, grant)| {
                        grant.network_id == network_id
                            && grant.device_ref == device_ref
                            && grant.scope_id == scope_id
                            && grant.proposal_id == proposal_id
                            && grant.note_id == note_id
                            && grant.current(&self.home)
                    })
                    .map(|(session, grant)| {
                        json!({"session_id":session,"target_scope_id":grant.target_scope_id,
                            "share_id":grant.share_id})
                    })
                    .collect();
                Ok(json!({"shares":shares}))
            }
            #[cfg(feature = "agent_network_mls")]
            Request::CancelClusterNote {
                session_id,
                target_scope_id,
                scope_id,
                share_id,
            } => {
                let slot = self.agents.handoff(&session_id, &target_scope_id)?;
                // A delayed cancellation must never withdraw a subsequent share.
                let cancelled = slot.as_ref().is_some_and(|pending| {
                    pending.share_id == share_id && pending.scope_id == scope_id
                });
                if cancelled {
                    *slot = None;
                }
                Ok(json!({"cancelled":cancelled}))
            }
            #[cfg(feature = "agent_network_mls")]
            Request::AdmitNetworkContext {
                scope_id,
                package_id,
                ciphertext_digest,
            } => {
                let scope = self
                    .scopes
                    .get_mut(&scope_id)
                    .ok_or(RuntimeError::ScopeDenied)?;
                policy_current(&self.home, scope, runtime)?;
                if scope.revoked {
                    return Err(RuntimeError::ScopeDenied);
                }
                scope.graph.admit_network_context(
                    runtime,
                    &self.home,
                    &package_id,
                    &ciphertext_digest,
                    scope.app == "dashboard",
                )
            }
            #[cfg(feature = "agent_network_mls")]
            Request::ApproveNetworkContextSend { .. }
            | Request::PrepareNetworkWork { .. }
            | Request::LaunchNetworkWork { .. } => Err(RuntimeError::ScopeDenied),
            Request::List => {
                for scope in self.scopes.values_mut().filter(|scope| !scope.revoked) {
                    // List only reads metadata after invalidated contexts have been cleared.
                    match policy::refresh_scope(&self.home, scope, runtime) {
                        Ok(_) | Err(RuntimeError::ScopeDenied) => {}
                        Err(error) => return Err(error),
                    }
                }
                #[cfg(feature = "agent_network_mls")]
                let networks_enabled = crate::guard_config_load::network_alpha_eligible()
                    && crate::guard_config_load::agent_networks_enabled(&self.home);
                let scopes = self
                    .scopes
                    .iter()
                    .map(|(id, scope)| {
                        let result = metadata(id, scope);
                        #[cfg(feature = "agent_network_mls")]
                        if networks_enabled {
                            let mut result = result;
                            result["network_context_admission"] = json!(
                                !scope.revoked && scope.graph.can_admit_network_context(runtime)
                            );
                            result["network_context_workspace_id"] =
                                json!(scope.graph.network_workspace_id());
                            result["network_execution_verified"] =
                                json!(runtime.status().execution_handoff_verified);
                            return result;
                        }
                        result
                    })
                    .collect::<Vec<_>>();
                Ok(json!({"scopes":scopes,
                    "agent_sessions":self.agents.metadata(std::time::Instant::now())}))
            }
            Request::Grant {
                workspace,
                app,
                sources,
                shared_notes,
            } => self.grant(runtime, workspace, app, sources, shared_notes),
            Request::Clear | Request::ForgetSaved => {
                let removal = crate::policy_store::context_assistance_registry::switching::DataRemoval::acquire(&self.home)?;
                // A failed close leaves this generation unavailable, never a
                // partially cleared graph eligible for later compilation.
                for scope in self.scopes.values_mut() {
                    scope.clear_contexts();
                    close_graph(runtime, &mut scope.graph)?;
                }
                #[cfg(target_os = "macos")]
                self.close_execution_lane(runtime)?;
                self.scopes.clear();
                self.forget_saved(removal)?;
                self.forget_picks();
                self.agents = Default::default();
                if let Some(notifications) = &self.notifications {
                    notifications.clear()?;
                }
                Ok(json!({"scopes":[], "cleared":true}))
            }
            Request::AuthorizeAgent {
                session_id,
                scope_id,
            } => self.authorize_agent(runtime, session_id, scope_id),
            Request::RevokeAgent { session_id } => {
                self.revoke_agent(runtime, &session_id)?;
                Ok(json!({"session_id":session_id,"revoked":true}))
            }
            Request::Revoke {
                scope_id,
                keep_scope_id,
            } => {
                // A pairing review must retain another grant in the selected
                // project. Check inside the actor before changing saved picks.
                if let Some(keep) = keep_scope_id {
                    if keep == scope_id {
                        return Err(RuntimeError::ScopeDenied);
                    }
                    let retained = self
                        .scopes
                        .get_mut(&keep)
                        .ok_or(RuntimeError::ContextStale)?;
                    policy_current(&self.home, retained, runtime)?;
                }
                // The live folder closes even when its record cannot be updated.
                let forgotten = self.forget_pick(&scope_id);
                let scope = self
                    .scopes
                    .get_mut(&scope_id)
                    .ok_or(RuntimeError::ScopeDenied)?;
                scope.clear_contexts();
                close_graph(runtime, &mut scope.graph)?;
                self.scopes.remove(&scope_id);
                forgotten.map(|_| json!({"revoked":true, "scope_id":scope_id}))
            }
            other => self.scoped(runtime, other),
        }?;
        if reads {
            self.receipts_current(read_scope.as_deref())?;
        }
        Ok(json!({"schema":"guard-cigar-workspace-result.v1", "data_role":true, "result":result}))
    }

    fn scoped(
        &mut self,
        runtime: &mut VerifiedRuntime,
        request: Request,
    ) -> Result<Value, RuntimeError> {
        let scope_id = match &request {
            Request::Refresh { scope_id }
            | Request::Withdraw { scope_id, .. }
            | Request::Compile { scope_id, .. }
            | Request::Explain { scope_id, .. } => scope_id,
            _ => return Err(RuntimeError::RequestInvalid),
        };
        if let Request::Withdraw { source_id, .. } = &request {
            return self.reset_scope(runtime, scope_id, Some(source_id));
        }
        let scope = self
            .scopes
            .get_mut(scope_id)
            .ok_or(RuntimeError::ScopeDenied)?;
        policy_current(&self.home, scope, runtime)?;
        match request {
            Request::Refresh { scope_id } => {
                let mut updated = BTreeMap::new();
                for source in scope.sources.values() {
                    let fresh = scope.root.read(&source.relative_path)?;
                    scope.graph.replace_source(
                        runtime,
                        &fresh.source_id,
                        fresh.documents.clone(),
                    )?;
                    updated.insert(fresh.source_id.clone(), fresh);
                }
                scope.clear_contexts();
                scope.sources = updated;
                Ok(metadata(&scope_id, scope))
            }
            Request::Withdraw {
                scope_id,
                source_id,
            } => {
                if !scope.sources.contains_key(&source_id) {
                    return Err(RuntimeError::ScopeDenied);
                }
                scope
                    .graph
                    .replace_source(runtime, &source_id, Vec::new())?;
                scope.sources.remove(&source_id);
                scope.clear_contexts();
                scope
                    .graph
                    .narrow_sources(runtime, allowed(&scope.sources, &scope.policy))?;
                scope.graph.create_view(
                    runtime,
                    "app",
                    allowed(&scope.sources, &scope.policy),
                    &scope.revision,
                    false,
                )?;
                scope.history.clear();
                Ok(metadata(&scope_id, scope))
            }
            Request::Compile { scope_id, query } => {
                if scope.app == "dashboard" && !scope.policy.features.review_briefs {
                    return Err(RuntimeError::ScopeDenied);
                }
                current_sources(scope)?;
                let required = if scope.policy.sources.native_policy_facts {
                    vec!["guard-policy-facts".into()]
                } else {
                    Vec::new()
                };
                scope.reserve_context();
                let context = scope
                    .graph
                    .compile(runtime, "app", &query, required, None)?;
                current_sources(scope)?;
                policy_current(&self.home, scope, runtime)?;
                let brief = context.brief().clone();
                let dependencies = context.dependencies(runtime)?;
                scope.contexts.insert(brief.snapshot_id.clone(), context);
                scope.history.expire(scope.policy.storage.retention_hours);
                scope.history.record_with_dependencies(
                    brief.clone(),
                    &scope.sources,
                    None,
                    &runtime.status().package_version,
                    &runtime.status().worker_fingerprint,
                    &dependencies,
                );
                Ok(json!({"brief":brief, "scope":metadata(&scope_id, scope), "current":true}))
            }
            Request::Explain { snapshot_id, .. } => {
                current_sources(scope)?;
                let context = scope
                    .contexts
                    .get(&snapshot_id)
                    .ok_or(RuntimeError::ContextStale)?;
                let explanation = scope.graph.explain(runtime, context)?;
                let brief = context.brief().clone();
                current_sources(scope)?;
                policy_current(&self.home, scope, runtime)?;
                Ok(json!({"brief":brief, "explanation":explanation, "current":true}))
            }
            _ => Err(RuntimeError::RequestInvalid),
        }
    }
}

fn close_graph(runtime: &mut VerifiedRuntime, graph: &mut Backend) -> Result<(), RuntimeError> {
    if let Err(error) = graph.forget(runtime) {
        runtime.close();
        return Err(error);
    }
    Ok(())
}

fn metadata(id: &str, scope: &Scope) -> Value {
    json!({"scope_id":id, "workspace":scope.root.path(), "app":scope.app, "policy_revision":scope.revision,
        "sources":scope.sources.values().map(|source| json!({"source_id":source.source_id,
            "path":source.relative_path, "sha256":source.sha256, "documents":source.documents.len()})).collect::<Vec<_>>(),
        "retained_contexts":scope.context_count(), "revoked":scope.revoked,"sharing":scope.graph.metadata(),
        "native_policy_facts":scope.policy.sources.native_policy_facts,
        "receipt_window":{"enabled":scope.policy.sources.sanitized_receipt_facts, "retained":scope.receipts.len(),
            "dropped":scope.receipts_dropped.to_string(), "coverage":"bounded_recent_native_receipts"}})
}
