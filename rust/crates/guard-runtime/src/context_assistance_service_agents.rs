use super::*;
use crate::context_assistance_agents::{Credential, Input};

fn offers_questions(home: &std::path::Path) -> bool {
    #[cfg(feature = "agent_network_mls")]
    return crate::context_assistance_engine::cluster_ask::offered(home);
    #[cfg(not(feature = "agent_network_mls"))]
    {
        let _ = home;
        false
    }
}

impl Service {
    /// Observe existing connection metadata without waking the worker or extending its lease.
    /// An ended pairing still leaves the question tools a person turned on.
    pub(crate) fn watch_agent_tools(
        &self,
        home: &std::path::Path,
        credential: Credential,
    ) -> Result<Value, String> {
        let asks = {
            let state = lock(&self.state)?;
            state.permitted() && state.settings.effective.features.agent_context
        } && offers_questions(home);
        let tools = match self.paired_tools(credential) {
            Err(code) if asks && code == "native_context_assistance_context_scope_denied" => {
                json!([])
            }
            tools => tools?,
        };
        Ok(
            json!({"schema":"guard-cigar-agent-data.v1","data_role":true,
            "result":{"tools":tools,"asks":asks}}),
        )
    }

    fn paired_tools(&self, credential: Credential) -> Result<Value, String> {
        let (actor, generation) = {
            let state = lock(&self.state)?;
            let actor = state
                .runtime
                .as_ref()
                .filter(|actor| actor.is_active())
                .ok_or("native_context_assistance_context_scope_denied")?;
            (actor.clone(), state.generation)
        };
        let tools = actor.call(move |_, engine| engine.agent_tool_names(&credential));
        let state = lock(&self.state)?;
        if state.generation != generation
            || state
                .runtime
                .as_ref()
                .is_none_or(|current| !Arc::ptr_eq(current, &actor))
        {
            return Err("native_context_assistance_context_stale".into());
        }
        let tools = tools.map_err(|error| format!("native_context_assistance_{}", error.code()))?;
        Ok(json!(tools))
    }

    pub(crate) fn agent(
        &self,
        home: &std::path::Path,
        store: &crate::policy_store::PolicySnapshotStore,
        input: Input,
    ) -> Result<Value, String> {
        self.wake_and_wait(home, |settings| settings.effective.features.agent_context);
        let (actor, generation) = {
            let mut state = lock(&self.state)?;
            let permitted = state.permitted() && state.settings.effective.features.agent_context;
            let ready = permitted
                && state
                    .runtime
                    .as_ref()
                    .is_some_and(|actor| actor.is_active());
            if matches!(input, Input::Discover {}) {
                drop(state);
                // Listed even while the worker starts; the call waits for it.
                let asks = permitted && offers_questions(home);
                return Ok(
                    json!({"schema":"guard-cigar-agent-data.v1","data_role":true,
                    "result":{"available":ready,"asks":asks,"tools":if ready { vec!["get_context_status"] } else { Vec::<&str>::new() }}}),
                );
            }
            if !ready {
                return Err("native_context_assistance_disabled".into());
            }
            let actor = state.runtime.as_ref().expect("ready checked above").clone();
            if input.uses_context() {
                state.last_used = Instant::now();
            }
            (actor, state.generation)
        };
        let policy = matches!(&input, Input::ReviewAction { .. })
            .then(|| crate::context_assistance_action_facts::Policy::current(store))
            .transpose()
            .map_err(|_| "native_context_assistance_context_stale")?;
        let fence = policy.clone();
        #[cfg(feature = "agent_network_mls")]
        let input = {
            let mut input = input;
            if let Input::AskCluster { arguments, .. } = &mut input {
                if arguments.recipient.is_some() {
                    use crate::context_assistance_engine::cluster_ask::approved_generation;
                    let approved = approved_generation(home).map_err(str::to_owned)?;
                    arguments.generation = Some(
                        store
                            .context_delivery_generation(approved)
                            .map_err(str::to_owned)?,
                    );
                }
            }
            input
        };
        let result = actor.call(move |runtime, engine| engine.agent(runtime, input, policy));
        let current = crate::guard_config_load::context_assistance_config(home)
            .unwrap_or_else(|_| AssistanceSettings::unavailable("configuration_unavailable"));
        self.configure_at(current, generation)?;
        let state = lock(&self.state)?;
        if state.generation != generation
            || state
                .runtime
                .as_ref()
                .is_none_or(|current| !Arc::ptr_eq(current, &actor))
        {
            return Err("native_context_assistance_context_stale".into());
        }
        drop(state);
        if let Some(fence) = fence {
            if crate::context_assistance_action_facts::Policy::current(store).as_ref() != Ok(&fence)
            {
                return Err("native_context_assistance_context_stale".into());
            }
        }
        result.map_err(|error| format!("native_context_assistance_{}", error.code()))
    }
}
