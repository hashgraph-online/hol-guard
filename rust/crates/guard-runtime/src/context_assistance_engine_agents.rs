use super::*;
use crate::context_assistance_agents::{Credential, Input};
use std::time::Instant;

impl Engine {
    pub(crate) fn agent_tool_names(
        &self,
        credential: &Credential,
    ) -> Result<Vec<&'static str>, RuntimeError> {
        let (_session, scope_id) = self.agents.authenticate(credential, Instant::now())?;
        match scope_id {
            Some(id) => self
                .scopes
                .get(&id)
                .filter(|scope| {
                    !scope.revoked
                        && scope.app != "dashboard"
                        && scope.policy.features.agent_context
                })
                .map(|scope| self.session_tools(scope, &_session))
                .ok_or(RuntimeError::ScopeDenied),
            None => Ok(vec!["get_context_status"]),
        }
    }

    pub(crate) fn agent(
        &mut self,
        runtime: &mut VerifiedRuntime,
        input: Input,
        policy: Option<crate::context_assistance_action_facts::Policy>,
    ) -> Result<Value, RuntimeError> {
        self.expire_notes(runtime)?;
        let now = Instant::now();
        let result = match input {
            Input::Discover {} => return Err(RuntimeError::RequestInvalid),
            Input::Begin {} => self.agents.begin(now)?,
            #[cfg(feature = "agent_network_mls")]
            Input::AskCluster { arguments, asker } => {
                self.ask_cluster(runtime, arguments.text, arguments.question_id, &asker)?
            }
            #[cfg(feature = "agent_network_mls")]
            Input::ReadClusterAnswer { arguments } => {
                self.cluster_answer(runtime, &arguments.question_id)?
            }
            #[cfg(feature = "agent_network_mls")]
            Input::BeginConnector { binding } => {
                if !matches!(binding.app.as_str(), "grok-bot" | "muse-cloud")
                    || crate::agent_network_local::local_app_ids(
                        &self.home,
                        &binding.network,
                        &binding.device,
                        &[&binding.app],
                    )
                    .as_deref()
                        != Some(std::slice::from_ref(&binding.agent))
                {
                    return Err(RuntimeError::ScopeDenied);
                }
                self.agents.begin_connector(now, binding)?
            }
            input => {
                let credential = match &input {
                    #[cfg(feature = "agent_network_mls")]
                    Input::ReadClusterThread { credential, .. }
                    | Input::ReplyClusterThread { credential, .. } => credential,
                    Input::Status { credential, .. }
                    | Input::Compile { credential, .. }
                    | Input::Explain { credential, .. }
                    | Input::ReviewAction { credential, .. }
                    | Input::ProposeNote { credential, .. }
                    | Input::ProposalStatus { credential, .. }
                    | Input::ForgetProposal { credential, .. }
                    | Input::Close { credential } => credential,
                    _ => return Err(RuntimeError::RequestInvalid),
                };
                let (id, scope_id) = self.agents.authenticate(credential, now)?;
                #[cfg(feature = "agent_network_mls")]
                if matches!(
                    input,
                    Input::ReadClusterThread { .. } | Input::ReplyClusterThread { .. }
                ) {
                    let finished = self.agents.single_turn(&id)
                        && matches!(input, Input::ReplyClusterThread { .. });
                    let result = self.take_turn(runtime, &id, input)?;
                    self.agents.require_live(&id, Instant::now())?;
                    if finished {
                        self.revoke_agent(runtime, &id)?;
                    }
                    return Ok(
                        json!({"schema":"guard-cigar-agent-data.v1","data_role":true,"result":result}),
                    );
                }
                let closing = matches!(&input, Input::Close { .. });
                #[cfg(feature = "agent_network_mls")]
                if self.agents.connector(&id).is_some()
                    && !closing
                    && !matches!(input, Input::Status { .. })
                {
                    return Err(RuntimeError::ScopeDenied);
                }
                let result = if closing {
                    self.revoke_agent(runtime, &id)?;
                    json!({"phase":"closed", "tools":[]})
                } else if let Some(scope_id) = scope_id {
                    let scope = self
                        .scopes
                        .get_mut(&scope_id)
                        .ok_or(RuntimeError::ScopeDenied)?;
                    if scope.app == "dashboard" || !scope.policy.features.agent_context {
                        return Err(RuntimeError::ScopeDenied);
                    }
                    // Connector status describes the live session, not cached
                    // context. Drop expired sources before reporting it.
                    #[cfg(feature = "agent_network_mls")]
                    let connector_status = matches!(input, Input::Status { .. })
                        && self.agents.connector(&id).is_some();
                    #[cfg(not(feature = "agent_network_mls"))]
                    let connector_status = false;
                    if connector_status {
                        policy::refresh_scope(&self.home, scope, runtime)?;
                    } else {
                        policy_current(&self.home, scope, runtime)?;
                    }
                    let shared = scope.graph.is_shared();
                    match input {
                        Input::Status { .. } => {
                            let status = json!({"phase":"authorized", "session_id":id, "scope_id":scope_id,
                            "app":self.scopes[&scope_id].app,"identity_binding":"human_paired_mcp_process", "harness_route_qualification":"not_established",
                            "tools":self.session_tools(&self.scopes[&scope_id],&id),"sharing":self.scopes[&scope_id].graph.metadata()});
                            #[cfg(feature = "agent_network_mls")]
                            let status = if let Some(thread_id) = self.turn_due(runtime, &id) {
                                let mut status = status;
                                status["cluster_turn"] = json!(true);
                                status["cluster_thread_id"] = json!(thread_id);
                                status
                            } else {
                                status
                            };
                            status
                        }
                        Input::Compile { arguments, .. } => {
                            let context = if shared {
                                self.shared_agent_context(
                                    runtime,
                                    &id,
                                    &scope_id,
                                    arguments.query,
                                    None,
                                )?
                            } else {
                                self.execute(
                                    runtime,
                                    Request::Compile {
                                        scope_id,
                                        query: arguments.query,
                                    },
                                )?
                            };
                            let snapshot = context["result"]["brief"]["snapshot_id"]
                                .as_str()
                                .ok_or(RuntimeError::ContextStale)?;
                            self.agents.retain_snapshot(&id, snapshot.into())?;
                            context
                        }
                        Input::Explain { arguments, .. } => {
                            self.agents.require_snapshot(&id, &arguments.snapshot_id)?;
                            if shared {
                                self.shared_agent_context(
                                    runtime,
                                    &id,
                                    &scope_id,
                                    String::new(),
                                    Some(arguments.snapshot_id),
                                )?
                            } else {
                                self.execute(
                                    runtime,
                                    Request::Explain {
                                        scope_id,
                                        snapshot_id: arguments.snapshot_id,
                                    },
                                )?
                            }
                        }
                        Input::ReviewAction { arguments, .. } => {
                            if let Some(snapshot) = &arguments.snapshot_id {
                                self.agents.require_snapshot(&id, snapshot)?;
                            }
                            let context = self.action(
                                runtime,
                                &scope_id,
                                &arguments.decision_id,
                                arguments.snapshot_id.as_deref(),
                                policy.as_ref().ok_or(RuntimeError::ScopeDenied)?,
                            )?;
                            let snapshot = context["result"]["brief"]["snapshot_id"]
                                .as_str()
                                .ok_or(RuntimeError::ContextStale)?;
                            self.agents.retain_snapshot(&id, snapshot.into())?;
                            context
                        }
                        Input::ProposeNote { arguments, .. } => {
                            self.agents.require_snapshot(&id, &arguments.snapshot_id)?;
                            current_sources(scope)?;
                            let context = scope
                                .agent_contexts
                                .get(&id)
                                .and_then(|c| c.get(&arguments.snapshot_id))
                                .ok_or(RuntimeError::ContextStale)?;
                            let result = scope.graph.propose(
                                runtime,
                                context,
                                &id,
                                &arguments.request_key,
                                &arguments.text,
                            )?;
                            current_sources(scope)?;
                            policy_current(&self.home, scope, runtime)?;
                            result
                        }
                        Input::ProposalStatus { arguments, .. } => scope.graph.proposal_status(
                            runtime,
                            &id,
                            &arguments.request_key,
                            false,
                        )?,
                        Input::ForgetProposal { arguments, .. } => scope.graph.proposal_status(
                            runtime,
                            &id,
                            &arguments.request_key,
                            true,
                        )?,
                        _ => return Err(RuntimeError::RequestInvalid),
                    }
                } else if matches!(input, Input::Status { .. }) {
                    json!({"phase":"pending","session_id":id,"tools":["get_context_status"]})
                } else {
                    return Err(RuntimeError::ScopeDenied);
                };
                if !closing {
                    self.agents.require_live(&id, Instant::now())?;
                }
                result
            }
        };
        Ok(json!({"schema":"guard-cigar-agent-data.v1","data_role":true,"result":result}))
    }

    pub(super) fn authorize_agent(
        &mut self,
        runtime: &mut VerifiedRuntime,
        session_id: String,
        scope_id: String,
    ) -> Result<Value, RuntimeError> {
        let scope = self
            .scopes
            .get_mut(&scope_id)
            .ok_or(RuntimeError::ScopeDenied)?;
        if scope.app == "dashboard" || !scope.policy.features.agent_context {
            return Err(RuntimeError::ScopeDenied);
        }
        policy_current(&self.home, scope, runtime)?;
        let shared = scope.graph.is_shared();
        #[cfg(feature = "agent_network_mls")]
        if let Some(binding) = self.agents.connector(&session_id) {
            if !shared || binding.scope != scope_id || binding.app != scope.app {
                return Err(RuntimeError::ScopeDenied);
            }
        }
        self.agents
            .authorize_mode(&session_id, &scope_id, Instant::now(), shared)?;
        if shared {
            let prepared = (|| {
                scope.graph.create_view(
                    runtime,
                    &session_id,
                    allowed(&scope.sources, &scope.policy),
                    &scope.revision,
                    true,
                )?;
                scope.graph.prepare_view(
                    runtime,
                    &session_id,
                    Some(self.agents.expires(&session_id)?),
                )?;
                self.agents.require_live(&session_id, Instant::now())
            })();
            if let Err(error) = prepared {
                if scope.graph.remove_view(runtime, &session_id).is_err() {
                    runtime.close();
                }
                let _ = self.agents.revoke(&session_id);
                return Err(error);
            }
        }
        Ok(
            json!({"session_id":session_id,"scope_id":scope_id,"authorized":true,"lease_seconds":if shared{300}else{3600}}),
        )
    }
    pub(super) fn revoke_agent(
        &mut self,
        runtime: &mut VerifiedRuntime,
        id: &str,
    ) -> Result<(), RuntimeError> {
        // Invalidate access even when a project cannot release its view.
        let revoked = self.agents.revoke(id);
        let mut cleanup = Ok(());
        for scope in self.scopes.values_mut() {
            if !scope.revoked {
                cleanup = cleanup.and(scope.graph.remove_view(runtime, id));
            }
            scope.agent_contexts.remove(id);
        }
        cleanup.and(revoked)
    }
    fn shared_agent_context(
        &mut self,
        runtime: &mut VerifiedRuntime,
        id: &str,
        scope_id: &str,
        query: String,
        snapshot: Option<String>,
    ) -> Result<Value, RuntimeError> {
        self.drain_receipts(runtime)?;
        let expires = self.agents.expires(id)?;
        let scope = self
            .scopes
            .get_mut(scope_id)
            .ok_or(RuntimeError::ScopeDenied)?;
        policy_current(&self.home, scope, runtime)?;
        current_sources(scope)?;
        let (brief, explanation) = if let Some(snapshot) = snapshot {
            let context = scope
                .agent_contexts
                .get(id)
                .and_then(|c| c.get(&snapshot))
                .ok_or(RuntimeError::ContextStale)?;
            (
                context.brief().clone(),
                Some(scope.graph.explain(runtime, context)?),
            )
        } else {
            scope.reserve_context();
            let required = if scope.policy.sources.native_policy_facts {
                vec!["guard-policy-facts".into()]
            } else {
                vec![]
            };
            let context = scope
                .graph
                .compile(runtime, id, &query, required, Some(expires))?;
            let brief = context.brief().clone();
            let dependencies = context.dependencies(runtime)?;
            scope.history.expire(scope.policy.storage.retention_hours);
            scope.history.record_with_dependencies(
                brief.clone(),
                &scope.sources,
                None,
                &runtime.status().package_version,
                &runtime.status().worker_fingerprint,
                &dependencies,
            );
            scope
                .agent_contexts
                .entry(id.into())
                .or_default()
                .insert(brief.snapshot_id.clone(), context);
            (brief, None)
        };
        current_sources(scope)?;
        policy_current(&self.home, scope, runtime)?;
        let value = json!({"schema":"guard-cigar-workspace-result.v1","data_role":true,"result":{
            "brief":brief,"explanation":explanation,"scope":metadata(scope_id,scope),"sharing":scope.graph.metadata(),"current":true}});
        self.receipts_current(Some(scope_id))?;
        Ok(value)
    }
}

impl Engine {
    fn session_tools(&self, scope: &Scope, _session: &str) -> Vec<&'static str> {
        #[cfg(feature = "agent_network_mls")]
        if self.agents.connector(_session).is_some() {
            let mut tools = vec!["get_context_status"];
            if self.thread_for(_session).is_some() {
                tools.extend(["read_cluster_thread", "reply_cluster_thread"]);
            }
            return tools;
        }
        let mut tools = vec![
            "get_context_status",
            "get_guard_context",
            "explain_guard_context",
        ];
        if scope.policy.sources.native_policy_facts {
            tools.push("explain_guard_action");
        }
        if scope.graph.is_shared() && scope.graph.access().propose {
            tools.extend([
                "propose_guard_context_note",
                "get_guard_context_proposal_status",
                "forget_guard_context_proposal",
            ]);
        }
        #[cfg(feature = "agent_network_mls")]
        if self.thread_for(_session).is_some() {
            tools.extend(["read_cluster_thread", "reply_cluster_thread"]);
        }
        tools
    }
}
