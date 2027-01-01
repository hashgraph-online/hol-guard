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
#[path = "context_assistance_engine_scoped.rs"]
mod scoped;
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
#[path = "context_assistance_engine_draft.rs"]
pub(crate) mod draft;
#[cfg(feature = "agent_network_mls")]
#[path = "context_assistance_engine_network_work.rs"]
mod network_work;
#[cfg(feature = "agent_network_mls")]
#[path = "context_assistance_engine_thread.rs"]
mod thread;
#[cfg(feature = "agent_network_mls")]
pub(crate) use thread::ask::offered as cluster_ask_offered;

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

pub(crate) struct Engine {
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
    #[cfg(feature = "agent_network_mls")]
    threads: BTreeMap<String, thread::Conversation>,
    #[cfg(feature = "agent_network_mls")]
    asked: VecDeque<std::time::Instant>,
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
        #[cfg(feature = "agent_network_mls")]
        engine.advance_inboxes(runtime);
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
            #[cfg(feature = "agent_network_mls")]
            threads: Default::default(),
            #[cfg(feature = "agent_network_mls")]
            asked: Default::default(),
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
            #[cfg(feature = "agent_network_mls")]
            Request::GrantClusterProjects {
                network_id,
                device_ref,
                workspace,
                apps,
                previous_thread,
            } => self.grant_cluster_projects(
                runtime,
                &network_id,
                &device_ref,
                workspace,
                apps,
                previous_thread.as_deref(),
            ),
            #[cfg(feature = "agent_network_mls")]
            Request::ClusterDraft { .. } => Err(RuntimeError::ScopeDenied),
            #[cfg(feature = "agent_network_mls")]
            Request::StartClusterThread {
                inboxes,
                continues,
                draft_revision,
                network_id,
                device_ref,
                participants,
                message,
                attachment,
            } => {
                let draft = draft_revision
                    .map(|revision| {
                        draft::checked(&self.home, &network_id, &device_ref, &revision, &message)
                    })
                    .transpose()?;
                self.start_thread(
                    runtime,
                    network_id,
                    device_ref,
                    participants,
                    (message, draft, inboxes, continues),
                    attachment,
                )
            }
            #[cfg(feature = "agent_network_mls")]
            Request::ClusterAsk { .. }
            | Request::AllowClusterAsk { .. }
            | Request::StopClusterAsk { .. } => self.cluster_ask_request(request),
            #[cfg(feature = "agent_network_mls")]
            Request::ClusterThread { network_id } => self.thread_status(runtime, &network_id),
            #[cfg(feature = "agent_network_mls")]
            Request::StopClusterThread {
                network_id,
                thread_id,
            } => self.stop_thread(runtime, &network_id, &thread_id),
            #[cfg(feature = "agent_network_mls")]
            Request::SaveClusterBrief {
                network_id,
                device_ref,
                scope_id,
                text,
            } => self.save_cluster_brief(runtime, &network_id, &device_ref, &scope_id, &text),
            #[cfg(feature = "agent_network_mls")]
            Request::SaveClusterReply {
                network_id,
                thread_id,
                app,
                text,
            } => self.save_cluster_reply(runtime, &network_id, &thread_id, &app, &text),
            #[cfg(feature = "agent_network_mls")]
            Request::ClusterNotes {
                scope_id,
                network_id,
            } => self.thread_notes(runtime, &scope_id, network_id.as_deref()),
            Request::ListAgents => {
                let now = std::time::Instant::now();
                Ok(json!({
                    "agent_sessions": self.agents.metadata(now),
                    "occupied_sessions": self.agents.occupied(now),
                }))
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
            Request::AdmitNetworkContext {
                scope_id,
                package_id,
                ciphertext_digest,
            } => {
                // Admission consumes the preview key. Let the round read its reply first.
                if self.awaiting_answer(&package_id) {
                    return Err(RuntimeError::Busy);
                }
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
                            if !scope.revoked && !scope.graph.note_networks.is_empty() {
                                result["received_note_networks"] = json!(scope.graph.note_networks);
                            }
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
                #[cfg(feature = "agent_network_mls")]
                self.threads.clear();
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
                #[cfg(feature = "agent_network_mls")]
                let forgotten = forgotten.and(self.forget_ask_for(&scope_id));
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
