use super::*;

impl Engine {
    // One folder selection, one notes-only grant per app. Do not replace
    // existing projects or pair any processes during project setup.
    #[cfg(feature = "agent_network_mls")]
    pub(super) fn grant_cluster_projects(
        &mut self,
        runtime: &mut VerifiedRuntime,
        network: &str,
        device: &str,
        workspace: PathBuf,
        apps: Vec<String>,
        previous_thread: Option<&str>,
    ) -> Result<Value, RuntimeError> {
        let names: Vec<_> = apps.iter().map(String::as_str).collect();
        // Completing a team may need just one new project. Keep the same
        // no-eviction capacity check even for that last app.
        if !(1..=4).contains(&apps.len())
            || names.iter().collect::<BTreeSet<_>>().len() != apps.len()
            || crate::agent_network_local::local_app_ids(&self.home, network, device, &names)
                .is_none()
        {
            return Err(RuntimeError::ScopeDenied);
        }
        if previous_thread.is_none() {
            crate::context_assistance_op::prepare_starter(&workspace);
        }
        let root = SourceRoot::inspect(&workspace)?;
        // The previous round is a shortcut for choosing a team, never a grant.
        // A replacement directory at the same path needs a new selection.
        if let Some(id) = previous_thread {
            let record = thread::latest_record(&self.home, network)?;
            let round = &record["thread"];
            // Linked inboxes have no project to reopen on this device.
            // Recheck the local folder and require a fresh notes-only grant.
            let offset = if let Some(inboxes) = round["inbox_names"].as_array() {
                let n = inboxes.len();
                let ended = self.thread_status(runtime, network)?;
                if n == 0
                    || ended["thread"]["ended"] != true
                    || ended["thread"]["thread_id"] != id
                    || names != ["codex"]
                    || round["participants"].as_array().map(Vec::len) != Some(n + 1)
                    || !(0..n).all(|i| {
                        round["participants"][i]
                            .as_str()
                            .is_some_and(|app| app.starts_with("inbox:"))
                    })
                {
                    return Err(RuntimeError::ContextStale);
                }
                n
            } else if !round["next"].is_null() {
                return Err(RuntimeError::ContextStale);
            } else {
                0
            };
            let matches = |list: &Value, expected: Value| {
                list.as_array().and_then(|v| v.get(offset..))
                    == expected.as_array().map(Vec::as_slice)
            };
            if record["device"] != device
                || round["thread_id"] != id
                || !matches(&round["participants"], json!(apps))
                || !matches(&round["folders"], json!(vec![&workspace; apps.len()]))
                || !matches(
                    &record["roots"],
                    json!(vec![root.identity_digest(); apps.len()]),
                )
            {
                return Err(RuntimeError::ContextStale);
            }
        }
        if root.path() != workspace
            || self
                .scopes
                .values()
                .any(|s| s.root.path() == root.path() && apps.contains(&s.app))
        {
            return Err(RuntimeError::ContextConflict);
        }
        if self.scopes.len() + apps.len() > self.limits.max_active_workspaces as usize {
            return Err(RuntimeError::ResourceLimit);
        }
        let mut created = Vec::new();
        for app in apps {
            match self.grant_root(
                runtime,
                root.clone(),
                app,
                vec![],
                NotesAccess {
                    read: true,
                    propose: true,
                },
            ) {
                Ok(grant) => created.push(grant),
                Err(error) => {
                    for grant in created {
                        if let Some(mut scope) = grant["scope_id"]
                            .as_str()
                            .and_then(|id| self.scopes.remove(id))
                        {
                            scope.graph.close(runtime)?;
                        }
                    }
                    return Err(error);
                }
            }
        }
        Ok(json!({"scopes":created}))
    }

    /// Opens one app's project again for a saved choice, in the same folder.
    #[cfg(feature = "agent_network_mls")]
    pub(super) fn reopen_cluster_project(
        &mut self,
        runtime: &mut VerifiedRuntime,
        workspace: &std::path::Path,
        digest: &str,
        app: &str,
    ) -> Result<String, RuntimeError> {
        let root = SourceRoot::inspect(workspace)?;
        // A replacement folder at the same path needs a new choice.
        if root.path() != workspace || root.identity_digest() != digest {
            return Err(RuntimeError::ContextStale);
        }
        let notes = NotesAccess {
            read: true,
            propose: true,
        };
        let grant = self.grant_root(runtime, root, app.to_owned(), vec![], notes)?;
        grant["scope_id"]
            .as_str()
            .map(str::to_owned)
            .ok_or(RuntimeError::ContextStale)
    }

    pub(super) fn grant(
        &mut self,
        runtime: &mut VerifiedRuntime,
        workspace: PathBuf,
        app: String,
        paths: Vec<String>,
        shared_notes: NotesAccess,
    ) -> Result<Value, RuntimeError> {
        // A project picked by hand replaces CIGAR's automatic one for it.
        self.make_room(runtime, &workspace, &app)?;
        self.grant_root(
            runtime,
            SourceRoot::inspect(&workspace)?,
            app,
            paths,
            shared_notes,
        )
    }

    fn grant_root(
        &mut self,
        runtime: &mut VerifiedRuntime,
        root: SourceRoot,
        app: String,
        paths: Vec<String>,
        shared_notes: NotesAccess,
    ) -> Result<Value, RuntimeError> {
        if self.scopes.len() >= self.limits.max_active_workspaces as usize {
            return Err(RuntimeError::ResourceLimit);
        }
        if paths.len() > 32 {
            return Err(RuntimeError::PathLimit);
        }
        if app != "dashboard"
            && !(matches!(app.as_str(), "grok-bot" | "muse-cloud")
                && crate::guard_config_load::agent_networks_enabled(&self.home))
            && crate::guard_config_harness::canonical_harness_id(&app) != Some(app.as_str())
        {
            return Err(RuntimeError::ScopeDenied);
        }
        root.revalidate()?;
        if root.path().starts_with(&self.home) {
            return Err(RuntimeError::ScopeDenied);
        }
        let policy = effective(&self.home, &root)?;
        if self.scopes.len() >= policy.limits.max_active_workspaces as usize {
            return Err(RuntimeError::ResourceLimit);
        }
        if app != "dashboard"
            && !policy.features.agent_context
            && !(cfg!(target_os = "macos")
                && policy.features.execution_context
                && policy.sources.native_policy_facts
                && matches!(app.as_str(), "pi" | "omp"))
        {
            return Err(RuntimeError::ScopeDenied);
        }
        if !paths.is_empty() && !policy.sources.workspace_documents {
            return Err(RuntimeError::ScopeDenied);
        }
        if self
            .scopes
            .values()
            .any(|scope| scope.root.path() == root.path() && scope.app == app)
        {
            return Err(RuntimeError::ScopeDenied);
        }
        let mut sources = BTreeMap::new();
        for path in paths {
            let source = root.read(&path)?;
            if sources.insert(source.source_id.clone(), source).is_some() {
                return Err(RuntimeError::RequestInvalid);
            }
        }
        let id = self.admit_scope(runtime, root, app, policy, sources, shared_notes)?;
        self.remember_pick(&id, Some(shared_notes));
        Ok(metadata(&id, &self.scopes[&id]))
    }

    /// Opens a graph over already-read sources and keeps it as a live scope.
    pub(super) fn admit_scope(
        &mut self,
        runtime: &mut VerifiedRuntime,
        root: SourceRoot,
        app: String,
        policy: ContextAssistanceConfig,
        sources: BTreeMap<String, AdmittedFile>,
        shared_notes: NotesAccess,
    ) -> Result<String, RuntimeError> {
        let revision = revision(&policy)?;
        let mut nonce = [0_u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| RuntimeError::ResourceLimit)?;
        let id = format!("scope:{:x}", Sha256::digest(nonce));
        let mut graph = self.open_backend(runtime, &id, &root, &app, &policy, shared_notes)?;
        let result = (|| {
            cache::initialize_graph(runtime, &mut graph, &sources, &policy, &revision)?;
            if effective(&self.home, &root)? != policy {
                return Err(RuntimeError::ContextStale);
            }
            Ok(())
        })();
        if let Err(error) = result {
            let _ = graph.close(runtime);
            return Err(error);
        }
        let scope = Scope {
            root,
            app,
            policy,
            revision,
            graph,
            sources,
            contexts: BTreeMap::new(),
            agent_contexts: BTreeMap::new(),
            action_context: None,
            #[cfg(feature = "agent_network_mls")]
            network_review: None,
            #[cfg(feature = "agent_network_mls")]
            peer_permissions: Default::default(),
            history: Default::default(),
            revoked: false,
            epoch: Default::default(),
            receipts: VecDeque::new(),
            receipts_dropped: 0,
        };
        self.scopes.insert(id.clone(), scope);
        Ok(id)
    }
}
