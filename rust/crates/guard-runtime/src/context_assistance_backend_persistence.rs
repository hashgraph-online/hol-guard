//! Saved evidence is readmitted only after the current protected file grants.
//! Private persistence uses a broker without enabling app-to-app sharing.
use super::*;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}
impl Backend {
    #[cfg(feature = "agent_network_mls")]
    pub(in super::super) fn received_notes(
        &self,
        runtime: &VerifiedRuntime,
        home: &std::path::Path,
        network: &str,
        selected: Option<&str>,
    ) -> Result<Vec<Value>, RuntimeError> {
        let (Some(Mode::Shared(domain)), Some(workspace)) =
            (&self.mode, self.network_workspace_id.as_deref())
        else {
            return Ok(Vec::new());
        };
        self.check_cache_read()?;
        if !self.access.read || !self.is_shared() {
            return Err(RuntimeError::ScopeDenied);
        }
        let mut notes = Vec::new();
        // Keep the existing note budget independent of incoming replies.
        let mut replies = Vec::new();
        let mut note_bytes = 0;
        let mut reply_bytes = 0;
        let mut sources: Vec<_> =
            crate::agent_network_local::reviewed_workspace_sources(home, workspace)
                .into_iter()
                .collect();
        sources.sort_by_key(|(_, item)| std::cmp::Reverse(item.reply_order));
        for (source, approved) in sources {
            if approved.note_network.as_deref() != Some(network)
                || !self.network_sources.contains(&source)
            {
                continue;
            }
            let Ok(docs) =
                runtime.reviewed_network_documents(domain, &source, &approved.source_digest)
            else {
                continue;
            };
            let (items, bytes) = if approved.reply_order.is_some() {
                (&mut replies, &mut reply_bytes)
            } else {
                (&mut notes, &mut note_bytes)
            };
            for doc in docs.values() {
                if selected.is_some_and(|id| id != doc.id)
                    || items.len() >= 32
                    || *bytes + doc.text.len() > 32768
                {
                    continue;
                }
                *bytes += doc.text.len();
                items.push(
                    json!({"id": doc.id, "text": doc.text, "received":format!("{source}:{}", approved.source_digest)}),
                );
            }
        }
        // The picker displays the last item first.
        notes.extend(replies.into_iter().rev());
        Ok(notes)
    }
    #[cfg(feature = "agent_network_mls")]
    pub(in super::super) fn bind_network_workspace(
        &mut self,
        scope: &guard_context_assistance::EvidenceScope,
    ) {
        self.network_workspace_id = Some(scope.namespace_sha256().into());
    }

    #[cfg(feature = "agent_network_mls")]
    pub(in super::super) fn network_workspace_id(&self) -> Option<&str> {
        self.network_workspace_id.as_deref()
    }

    #[cfg(feature = "agent_network_mls")]
    pub(in super::super) fn refresh_network_sources(
        &mut self,
        runtime: &mut VerifiedRuntime,
        home: &std::path::Path,
    ) -> Result<bool, RuntimeError> {
        let (Some(Mode::Shared(domain)), Some(workspace)) =
            (&self.mode, self.network_workspace_id.as_deref())
        else {
            return Ok(false);
        };
        let mut sources = BTreeSet::new();
        let mut networks = BTreeSet::new();
        if self.can_admit_network_context(runtime) {
            for (source, approved) in
                crate::agent_network_local::reviewed_workspace_sources(home, workspace)
            {
                if !self.network_sources.contains(&source) {
                    match runtime.restore_network_context_source(
                        domain,
                        &approved.package_id,
                        &source,
                        &approved.source_digest,
                    ) {
                        Ok(()) => {}
                        Err(
                            RuntimeError::WorkerRejected
                            | RuntimeError::ContextStale
                            | RuntimeError::ScopeDenied,
                        ) => continue,
                        Err(error) => return Err(error),
                    }
                }
                networks.extend(approved.note_network);
                sources.insert(source);
            }
        }
        self.note_networks = networks;
        if sources == self.network_sources {
            return Ok(false);
        }
        let removed = !self.network_sources.is_subset(&sources);
        self.revoke_network_source_clients(runtime)?;
        self.network_sources = sources;
        Ok(removed)
    }

    #[cfg(feature = "agent_network_mls")]
    fn revoke_network_source_clients(
        &mut self,
        runtime: &mut VerifiedRuntime,
    ) -> Result<(), RuntimeError> {
        let mut first_error = None;
        for view in self.views.values_mut() {
            if let View::Shared { client, .. } = view {
                if let Some(handle) = client.take() {
                    match runtime.revoke_broker_client(&handle) {
                        Ok(()) | Err(RuntimeError::ScopeDenied) => {}
                        Err(error) => {
                            first_error.get_or_insert(error);
                        }
                    }
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    #[cfg(feature = "agent_network_mls")]
    pub(in super::super) fn can_admit_network_context(&self, runtime: &VerifiedRuntime) -> bool {
        match &self.mode {
            Some(Mode::Shared(domain))
                if self.has_cache() && self.network_workspace_id.is_some() =>
            {
                runtime
                    .can_quarantine_network_context(domain)
                    .unwrap_or(false)
                    && runtime
                        .can_install_network_context_source(domain)
                        .unwrap_or(false)
            }
            _ => false,
        }
    }

    #[cfg(feature = "agent_network_mls")]
    pub(in super::super) fn admit_network_context(
        &mut self,
        runtime: &mut VerifiedRuntime,
        home: &std::path::Path,
        package_id: &str,
        ciphertext_digest: &str,
        dashboard_project: bool,
    ) -> Result<Value, RuntimeError> {
        self.check_cache()?;
        let Some(Mode::Shared(domain)) = &self.mode else {
            return Err(RuntimeError::ScopeDenied);
        };
        if !self.can_admit_network_context(runtime) {
            return Err(RuntimeError::ScopeDenied);
        }
        let workspace_id = self
            .network_workspace_id
            .as_deref()
            .ok_or(RuntimeError::ScopeDenied)?;
        let mut failed_source = None;
        let result = crate::agent_network_local::admit_verified_context(
            home,
            package_id,
            ciphertext_digest,
            workspace_id,
            dashboard_project,
            |admission| {
                use guard_context_assistance::{
                    BrokerNetworkContextDecision, BrokerNetworkContextReview,
                };
                if let Some((source, digest)) = admission.existing_source {
                    let verification = runtime
                        .restore_network_context_source(domain, package_id, &source, &digest);
                    if verification.is_err() {
                        failed_source = Some(source);
                    }
                    return verification;
                }
                if admission.documents.is_some()
                    && !runtime.can_install_network_context_source(domain)?
                {
                    return Err(RuntimeError::HandshakeFailed);
                }
                let state = runtime.quarantine_network_context(domain, admission.package)?;
                if state != BrokerNetworkContextReview::Admitted {
                    if !admission.eligible {
                        return Err(RuntimeError::ContextStale);
                    }
                    runtime.review_network_context(
                        domain,
                        package_id,
                        BrokerNetworkContextDecision::Admit,
                    )?;
                }
                if let Some((source, documents)) = admission.documents {
                    runtime
                        .install_network_context_source(domain, package_id, &source, documents)?;
                }
                Ok(())
            },
        );
        if let Some(source) = failed_source {
            self.network_sources.remove(&source);
            let _ = self.revoke_network_source_clients(runtime);
        }
        result
    }

    pub(in super::super) fn expire_cache(
        &mut self,
        runtime: &mut VerifiedRuntime,
    ) -> Result<bool, RuntimeError> {
        if self
            .cache
            .as_ref()
            .is_some_and(|c| now_ms() >= c.expires_at_ms())
        {
            self.forget(runtime)?;
            return Ok(true);
        }
        Ok(false)
    }
    pub(in super::super) fn open_saved(
        runtime: &mut VerifiedRuntime,
        config: &ContextAssistanceConfig,
        access: NotesAccess,
        slot: guard_context_assistance::EvidenceSlot,
    ) -> Result<Self, RuntimeError> {
        Self::validate_open(runtime, config, access)?;
        if config.storage.mode != guard_context_assistance::StorageMode::Sqlite
            || !runtime.status().persistence_compile_verified
        {
            return Err(RuntimeError::ScopeDenied);
        }
        let domain = runtime
            .open_persistent_broker_domain(&slot.domain_name(), config, slot.broker_storage()?)
            .map_err(|error| {
                if error == RuntimeError::WorkerRejected {
                    // This worker already passed the independent storage doctor. A
                    // rejected user store is preserved for explicit data repair.
                    RuntimeError::StorageRepairRequired
                } else {
                    error
                }
            })?;
        let restored = runtime.broker_storage_status(&domain)?["restored"]
            .as_bool()
            .ok_or(RuntimeError::HandshakeFailed)?;
        let mut result = Self::from_mode(Mode::Shared(domain), config, access);
        result.restored = restored;
        result.cache = Some(slot);
        Ok(result)
    }
    pub(super) fn has_cache(&self) -> bool {
        self.cache.is_some()
    }
    pub(super) fn check_cache(&mut self) -> Result<(), RuntimeError> {
        if let Some(cache) = &mut self.cache {
            cache.revalidate(now_ms())?;
        }
        Ok(())
    }
    pub(super) fn check_cache_read(&self) -> Result<(), RuntimeError> {
        if let Some(cache) = &self.cache {
            cache.check(now_ms())?;
        }
        Ok(())
    }
    pub(super) fn stage_notes(
        &mut self,
        runtime: &mut VerifiedRuntime,
        expected: &str,
        documents: &[ContextDocument],
    ) -> Result<(), RuntimeError> {
        if let Some(cache) = &mut self.cache {
            if let Err(error) = cache.stage_notes(expected, documents, now_ms()) {
                runtime.close();
                return Err(error);
            }
        }
        Ok(())
    }
    pub(super) fn commit_notes(
        &mut self,
        runtime: &mut VerifiedRuntime,
        version: &str,
        notes: Option<(Vec<ContextDocument>, BTreeSet<String>)>,
    ) -> Result<(), RuntimeError> {
        if let Some(cache) = &mut self.cache {
            let saved = notes.map(|(documents, basis)| guard_context_assistance::SavedNotes {
                documents,
                basis,
                version: version.into(),
                valid_until_ms: cache.expires_at_ms(),
            });
            if let Err(error) = cache.commit_notes(version, saved, now_ms()) {
                runtime.close();
                return Err(error);
            }
        }
        Ok(())
    }
    pub(in super::super) fn finish_sources(
        &mut self,
        runtime: &mut VerifiedRuntime,
    ) -> Result<(), RuntimeError> {
        if let Some((generation, scope, producer)) = self.deferred_scope.take() {
            if !self.access.read {
                self.deferred_scope = Some((generation, scope, producer));
                return Ok(());
            }
            let Some(Mode::Shared(domain)) = &self.mode else {
                return Err(RuntimeError::ScopeDenied);
            };
            let slot = self.cache.as_mut().ok_or(RuntimeError::ScopeDenied)?;
            generation.admit_deferred_scope(&scope, &producer, slot, runtime, domain, now_ms())?;
            return self.refresh_imported_notes(runtime, now_ms());
        }
        if self.cache.is_some() {
            return self.restore_notes(runtime);
        }
        if self.access.read {
            self.replace_source(runtime, "guard:notes", Vec::new())?;
        }
        Ok(())
    }
    fn restore_notes(&mut self, runtime: &mut VerifiedRuntime) -> Result<(), RuntimeError> {
        let Some(Mode::Shared(domain)) = &self.mode else {
            return Err(RuntimeError::ScopeDenied);
        };
        let (current, digest) = runtime.broker_source_digest(domain, "guard:notes")?;
        let cache = self.cache.as_mut().ok_or(RuntimeError::ScopeDenied)?;
        cache.reconcile_notes(&current.version, digest.as_deref(), now_ms())?;
        let saved = cache.notes().cloned();
        if self.restored && current.version != "0" && (self.access.read || saved.is_none()) {
            let docs = saved
                .as_ref()
                .map_or_else(Vec::new, |n| n.documents.clone());
            match runtime.resume_broker_source(domain, "guard:notes", docs.clone()) {
                Ok(revision) => {
                    self.note_revision = Some(revision);
                    self.notes = docs;
                    self.digests.insert(
                        "guard:notes".into(),
                        digest.ok_or(RuntimeError::ContextStale)?,
                    );
                    if let Some(saved) = saved {
                        self.note_basis = saved.basis;
                        self.note_expires = Some(
                            Instant::now()
                                + Duration::from_millis(
                                    saved.valid_until_ms.saturating_sub(now_ms()),
                                ),
                        );
                    }
                    return Ok(());
                }
                Err(RuntimeError::ContextStale) => {}
                Err(error) => return Err(error),
            }
        }
        self.replace_source(runtime, "guard:notes", Vec::new())
    }
    pub(in super::super) fn forget(
        &mut self,
        runtime: &mut VerifiedRuntime,
    ) -> Result<(), RuntimeError> {
        self.close(runtime)?;
        if let Some(cache) = self.cache.take() {
            cache.remove()?;
        }
        Ok(())
    }
}
