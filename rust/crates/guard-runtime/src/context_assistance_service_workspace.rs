//! Authenticated operator context requests and generation/privacy fences.
use super::*;

#[cfg(feature = "agent_network_mls")]
pub(crate) fn network_workspace_result(result: Value) -> Value {
    json!({"schema":"guard-cigar-workspace-result.v1","data_role":true,"result":result})
}

impl Service {
    /// Seeing or ending an app's permission to ask works with context turned
    /// off. Ending it goes on to a running worker, which may hold a question.
    #[cfg(feature = "agent_network_mls")]
    fn saved_ask(
        &self,
        home: &std::path::Path,
        store: &crate::policy_store::PolicySnapshotStore,
        request: &WorkspaceRequest,
    ) -> Result<Option<Value>, String> {
        use crate::context_assistance_engine::cluster_ask;
        let (permitted, worker) = {
            let state = lock(&self.state)?;
            let active = state.runtime.as_ref().filter(|actor| actor.status().active);
            let agents = state.settings.effective.features.agent_context;
            (
                state.permitted() && agents,
                active.filter(|_| state.permitted()).cloned(),
            )
        };
        match request {
            WorkspaceRequest::ClusterAsk {
                network_id,
                device_ref,
            } => cluster_ask::status(home, network_id, device_ref, |scope, approved| {
                let Some(actor) = worker.as_ref() else {
                    return Ok(false);
                };
                if store.context_delivery_generation(approved) != Ok(approved) {
                    return Ok(false);
                }
                actor.call(move |_, engine| engine.live_inbox_sender(&scope))
            })
            .map(|mut value| {
                value["paused"] = json!(!permitted);
                Some(value)
            }),
            WorkspaceRequest::StopClusterAsk { network_id } => {
                cluster_ask::withdraw(home, network_id).map(|off| worker.is_none().then_some(off))
            }
            _ => Ok(None),
        }
        .map_err(|error| format!("native_context_assistance_{}", error.code()))
    }

    pub(crate) fn workspace(
        &self,
        home: &std::path::Path,
        store: &crate::policy_store::PolicySnapshotStore,
        input: Value,
        access_write: bool,
        grant_write: bool,
    ) -> Result<Value, String> {
        let request: WorkspaceRequest = crate::strict_json::from_value(input)
            .map_err(|_| "native_context_assistance_workspace_input_invalid")?;
        let permitted = match &request {
            #[cfg(feature = "agent_network_mls")]
            WorkspaceRequest::AdmitNetworkContext { .. }
            | WorkspaceRequest::StartClusterThread { .. }
            | WorkspaceRequest::GrantClusterProjects { .. }
            | WorkspaceRequest::AllowClusterAsk { .. }
            | WorkspaceRequest::ReleaseAppMessage { .. }
            | WorkspaceRequest::SaveClusterReply { .. }
            | WorkspaceRequest::SaveClusterBrief { .. }
            | WorkspaceRequest::LaunchNetworkWork { .. }
            | WorkspaceRequest::ConnectClusterPeers { .. }
            | WorkspaceRequest::ApproveNetworkContextSend { .. } => grant_write,
            // Drafting uses a previously authorized project and cannot launch.
            #[cfg(feature = "agent_network_mls")]
            WorkspaceRequest::PrepareNetworkWork { .. }
            | WorkspaceRequest::StopClusterAsk { .. }
            | WorkspaceRequest::StopClusterThread { .. } => access_write,
            #[cfg(feature = "agent_network_mls")]
            WorkspaceRequest::ClusterAsk { .. }
            | WorkspaceRequest::ClusterThread { .. }
            | WorkspaceRequest::ClusterNotes { .. } => true,
            WorkspaceRequest::Grant { .. }
            | WorkspaceRequest::AuthorizeAgent { .. }
            | WorkspaceRequest::AdmitProposal { .. } => grant_write,
            WorkspaceRequest::List
            | WorkspaceRequest::ListAgents
            | WorkspaceRequest::Compile { .. }
            | WorkspaceRequest::Explain { .. } => true,
            WorkspaceRequest::Action { .. } => true,
            WorkspaceRequest::Data
            | WorkspaceRequest::History { .. }
            | WorkspaceRequest::HistoryDetail { .. }
            | WorkspaceRequest::Proposals { .. }
            | WorkspaceRequest::Proposal { .. } => true,
            _ => access_write,
        };
        if !permitted {
            return Err("native_context_assistance_workspace_input_invalid".into());
        }
        // A request can be drafted before the user enables project memory.
        #[cfg(feature = "agent_network_mls")]
        if let WorkspaceRequest::ClusterDraft {
            network_id,
            device_ref,
            update,
        } = request
        {
            return crate::context_assistance_engine::draft::access(
                home,
                &network_id,
                &device_ref,
                update,
            )
            .map(network_workspace_result)
            .map_err(|_| "native_context_assistance_context_stale".to_owned());
        }
        #[cfg(feature = "agent_network_mls")]
        if let Some(result) = self.saved_ask(home, store, &request)? {
            return Ok(network_workspace_result(result));
        }
        #[cfg(feature = "agent_network_mls")]
        if matches!(
            &request,
            WorkspaceRequest::PrepareNetworkWork { .. }
                | WorkspaceRequest::LaunchNetworkWork { .. }
        ) {
            crate::agent_network_local::require_networks(home)
                .map_err(|_| "native_context_assistance_scope_denied")?;
        }
        if matches!(
            &request,
            WorkspaceRequest::ClearNotes { .. }
                | WorkspaceRequest::Withdraw { .. }
                | WorkspaceRequest::Revoke { .. }
                | WorkspaceRequest::Clear
                | WorkspaceRequest::ForgetSaved
                | WorkspaceRequest::ResumeErasure
                | WorkspaceRequest::ForgetHistory
                | WorkspaceRequest::Refresh { .. }
        ) {
            self.drain_switch(home)?;
        }
        if let Some(result) = self.offline_data(home, &request)? {
            return Ok(result);
        }
        #[cfg(feature = "agent_network_mls")]
        let ending = matches!(request, WorkspaceRequest::StopClusterAsk { .. });
        #[cfg(not(feature = "agent_network_mls"))]
        let ending = false;
        let uses = !ending
            && !matches!(
                request,
                WorkspaceRequest::ListAgents
                    | WorkspaceRequest::Data
                    | WorkspaceRequest::History { .. }
                    | WorkspaceRequest::Proposals { .. }
            );
        if uses {
            self.wake_and_wait(home, |_| true);
        }
        let (actor, generation) = {
            let mut state = lock(&self.state)?;
            if !state.permitted() {
                return Err("native_context_assistance_disabled".into());
            }
            let actor = state
                .runtime
                .as_ref()
                .filter(|actor| actor.status().active)
                .cloned()
                .ok_or("native_context_assistance_runtime_not_verified")?;
            if uses {
                state.last_used = Instant::now();
            }
            (actor, state.generation)
        };
        #[cfg(feature = "agent_network_mls")]
        if let WorkspaceRequest::LaunchNetworkWork {
            scope_id,
            review_id,
            approval,
        } = request
        {
            let (id, launch, local) = actor
                .call(move |_, engine| engine.take_network_review(&scope_id, &review_id))
                .map_err(|_| "native_context_assistance_context_stale")?;
            // No approval consumption or process start inside a timed actor call.
            let outcome = crate::agent_network_local::network_host::launch_reviewed(
                home, store, &actor, &id, launch, local, *approval,
            );
            return match outcome {
                Ok((200..=299, value)) => Ok(network_workspace_result(value)),
                Ok((503, _)) | Err((503, _)) => {
                    Err("native_context_assistance_work_launch_unconfirmed".into())
                }
                Err((403, _)) => Err("native_context_assistance_work_approval_denied".into()),
                _ => Err("native_context_assistance_context_stale".into()),
            };
        }
        let policy = matches!(&request, WorkspaceRequest::Action { .. })
            .then(|| crate::context_assistance_action_facts::Policy::current(store))
            .transpose()
            .map_err(|_| "native_context_assistance_context_stale")?;
        let fence = policy.clone();
        let observation_reset = match &request {
            WorkspaceRequest::Refresh { scope_id }
            | WorkspaceRequest::Withdraw { scope_id, .. }
            | WorkspaceRequest::Revoke { scope_id, .. } => Some(Some(scope_id.clone())),
            WorkspaceRequest::Clear
            | WorkspaceRequest::ForgetSaved
            | WorkspaceRequest::ForgetHistory => Some(None),
            _ => None,
        };
        #[cfg(feature = "agent_network_mls")]
        let network_policy = if matches!(
            &request,
            WorkspaceRequest::ApproveNetworkContextSend { .. }
                | WorkspaceRequest::ConnectClusterPeers { .. }
                | WorkspaceRequest::PrepareNetworkWork { .. }
        ) {
            Some(store.network_dispatch_generation().map_err(str::to_owned)?)
        } else {
            None
        };
        #[cfg(feature = "agent_network_mls")]
        let request = {
            let mut request = request;
            if let WorkspaceRequest::StartClusterThread {
                inboxes: Some(plan),
                ..
            } = &mut request
            {
                plan.generation = Some(store.network_dispatch_generation().map_err(str::to_owned)?);
            }
            if let WorkspaceRequest::AllowClusterAsk {
                inbox: Some(choice),
                ..
            } = &mut request
            {
                choice.generation =
                    Some(store.network_dispatch_generation().map_err(str::to_owned)?);
            }
            request
        };
        let result = actor.call(move |runtime, engine| match request {
            #[cfg(feature = "agent_network_mls")]
            WorkspaceRequest::PrepareNetworkWork {
                scope_id,
                work_id,
                launch,
            } => engine
                .prepare_network_work(
                    runtime,
                    scope_id,
                    work_id,
                    *launch,
                    network_policy.ok_or(guard_context_assistance::RuntimeError::ScopeDenied)?,
                )
                .map(network_workspace_result),
            #[cfg(feature = "agent_network_mls")]
            WorkspaceRequest::ConnectClusterPeers {
                task_coordination,
                task_introductions,
                written_replies,
                request_id,
                scope_id,
                network_id,
                epoch,
                routes,
            } => engine
                .connect_cluster_peers(
                    runtime,
                    task_coordination,
                    task_introductions,
                    written_replies,
                    &request_id,
                    &scope_id,
                    &network_id,
                    epoch,
                    &routes,
                    network_policy.ok_or(guard_context_assistance::RuntimeError::ScopeDenied)?,
                )
                .map(network_workspace_result),
            #[cfg(feature = "agent_network_mls")]
            WorkspaceRequest::ApproveNetworkContextSend {
                scope_id,
                recipient_uaid,
                envelope,
            } => engine
                .approve_network_context_send(
                    runtime,
                    &scope_id,
                    network_policy.ok_or(guard_context_assistance::RuntimeError::ScopeDenied)?,
                    &recipient_uaid,
                    *envelope,
                )
                .map(network_workspace_result),
            other => engine.workspace(runtime, other, policy),
        });
        // Reload local/managed consent after work, outside every state lock.
        let current = crate::guard_config_load::context_assistance_config(home)
            .unwrap_or_else(|_| AssistanceSettings::unavailable("configuration_unavailable"));
        self.configure_at(current, generation)?;
        let mut state = lock(&self.state)?;
        if state.generation != generation
            || state
                .runtime
                .as_ref()
                .is_none_or(|current| !Arc::ptr_eq(current, &actor))
        {
            return Err("native_context_assistance_context_stale".into());
        }
        if result.is_ok() && observation_reset == Some(None) {
            state.observations.close();
            state.observations = Default::default();
        }
        let observations = Arc::clone(&state.observations);
        drop(state);
        if result.is_ok() {
            if let Some(Some(scope)) = observation_reset {
                observations.forget_scope(&scope)?;
            }
        }
        if let Some(fence) = fence {
            if crate::context_assistance_action_facts::Policy::current(store).as_ref() != Ok(&fence)
            {
                return Err("native_context_assistance_context_stale".into());
            }
        }
        result.map_err(|error| format!("native_context_assistance_{}", error.code()))
    }
}
