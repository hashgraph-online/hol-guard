//! Save only the reviewed brief or reply to the selected project's memory.
use super::*;

impl Conversation {
    pub(super) fn ended(&self) -> bool {
        self.receipts_only || self.replies.len() == self.apps.len()
    }

    pub(super) fn keep_receipts(&mut self) {
        self.receipts_only = true;
        self.attachment = None;
        self.participants.truncate(self.replies.len());
        self.message.clear();
        #[cfg(unix)]
        self.pending_turns.clear();
    }

    pub(super) fn has_received_note(&self) -> bool {
        self.attachment
            .as_ref()
            .is_some_and(|n| n.received.is_some())
    }
}

impl Engine {
    fn check_team(&self, network: &str, t: &Conversation) -> Result<(), RuntimeError> {
        let apps: Vec<_> = t.apps.iter().map(String::as_str).collect();
        if inbox::team_ids(&self.home, network, &t.device, &apps).as_ref() != Some(&t.ids) {
            return Err(RuntimeError::ScopeDenied);
        }
        Ok(())
    }

    // A saved reply is a receipt only. Never reopen the note or advance
    // the waiting participant when a sender repeats the same request.
    pub(super) fn received_reply_retry(
        &self,
        network: &str,
        session: &str,
        input: &Input,
    ) -> Result<bool, RuntimeError> {
        let Input::ReplyClusterThread { arguments, .. } = input else {
            return Ok(false);
        };
        let t = self.threads.get(network).ok_or(RuntimeError::ScopeDenied)?;
        if !t.receipts_only && !t.has_received_note() {
            return Ok(false);
        }
        let Some((_, text)) = t
            .participants
            .iter()
            .zip(&t.replies)
            .find(|((s, _), _)| s == session)
        else {
            return Ok(false);
        };
        self.check_team(network, t)?;
        if text != &arguments.text {
            return Err(RuntimeError::ScopeDenied);
        }
        Ok(true)
    }

    pub(super) fn check_thread(
        &mut self,
        runtime: &mut VerifiedRuntime,
        network: &str,
    ) -> Result<(), RuntimeError> {
        if self.threads.get(network).is_some_and(|t| t.receipts_only) {
            return Err(RuntimeError::ScopeDenied);
        }
        let received = self.check_received_turn(runtime, network)?;
        let t = self.threads.get(network).ok_or(RuntimeError::ScopeDenied)?;
        self.check_team(network, t)?;
        if let Some(round) = &t.inbox {
            round.check(&self.home, &mut self.scopes, t, network, runtime)?;
        }
        for ((session, id), app) in t.participants.iter().zip(&t.apps).skip(t.replies.len()) {
            // Round::check has checked the sender grant and current encrypted route.
            if t.inbox.is_some() && session.starts_with("inbox:") {
                continue;
            }
            let scope = self.scopes.get_mut(id).ok_or(RuntimeError::ScopeDenied)?;
            if received {
                policy::refresh_scope(&self.home, scope, runtime)?;
            } else {
                policy_current(&self.home, scope, runtime)?;
            }
            if scope.revoked
                || &scope.app != app
                || !scope.policy.features.agent_context
                || !scope.graph.is_shared()
                || !scope.graph.access().read
                || !scope.graph.access().propose
                || (!t.planned(session, id) && !self.agents.paired(session, id))
            {
                return Err(RuntimeError::ScopeDenied);
            }
        }
        Ok(())
    }

    // Only a separate dashboard grant can promote a reply to project memory.
    // Resolve the original project from the encrypted transcript, even after
    // the replying app closes. Never accept a destination from the caller.
    pub(in super::super) fn save_cluster_reply(
        &mut self,
        runtime: &mut VerifiedRuntime,
        network: &str,
        thread: &str,
        app: &str,
        text: &str,
    ) -> Result<Value, RuntimeError> {
        crate::agent_network_local::require_networks(&self.home)
            .map_err(|_| RuntimeError::ScopeDenied)?;
        let record = latest_record(&self.home, network)?;
        let conversation = &record["thread"];
        if app.starts_with("inbox:") || conversation["thread_id"] != thread || !valid(text) {
            return Err(RuntimeError::ContextStale);
        }
        let index = conversation["replies"]
            .as_array()
            .and_then(|rows| {
                rows.iter()
                    .position(|row| row["app"] == app && row["text"] == text)
            })
            .ok_or(RuntimeError::ScopeDenied)?;
        let folder = conversation["folders"][index]
            .as_str()
            .ok_or(RuntimeError::ScopeDenied)?;
        let path = PathBuf::from(folder);
        let expected = record["roots"][index]
            .as_str()
            .ok_or(RuntimeError::ContextStale)?;
        let root = SourceRoot::inspect(&path)?;
        if root.path() != path || root.identity_digest() != expected {
            return Err(RuntimeError::ContextStale);
        }
        let mut created = false;
        let id = if let Some((id, _)) = self
            .scopes
            .iter()
            .find(|(_, s)| s.app == app && s.root.path() == path)
        {
            id.clone()
        } else {
            // The explicit dashboard grant can reopen notes, never files or bot sessions.
            created = true;
            let grant = self.grant(
                runtime,
                path,
                app.to_owned(),
                Vec::new(),
                NotesAccess {
                    read: true,
                    propose: true,
                },
            )?;
            grant["scope_id"]
                .as_str()
                .ok_or(RuntimeError::ScopeDenied)?
                .to_owned()
        };
        let result = self
            .scopes
            .get(&id)
            .filter(|s| s.root.identity_digest() == expected)
            .ok_or(RuntimeError::ContextStale)
            .and_then(|s| s.root.revalidate())
            .and_then(|()| {
                self.save_reviewed_note(
                    runtime,
                    &id,
                    app,
                    &format!("reply:{thread}"),
                    &format!("Cluster reply from {app}\n{text}"),
                )
            });
        if created && result.is_err() {
            if let Some(mut scope) = self.scopes.remove(&id) {
                scope.graph.close(runtime)?;
            }
        }
        result
    }

    pub(in super::super) fn save_cluster_brief(
        &mut self,
        runtime: &mut VerifiedRuntime,
        network: &str,
        device: &str,
        id: &str,
        text: &str,
    ) -> Result<Value, RuntimeError> {
        let app = self
            .scopes
            .get(id)
            .ok_or(RuntimeError::ScopeDenied)?
            .app
            .clone();
        if !valid(text)
            || !valid(&format!("Shared by {app}\n{text}"))
            || local_app_ids(&self.home, network, device, &[&app]).is_none()
        {
            return Err(RuntimeError::ScopeDenied);
        }
        let key = hex::encode(crate::encrypted_secret_store::random_bytes(16));
        self.save_reviewed_note(runtime, id, &app, &format!("brief:{key}"), text)
    }

    pub(super) fn select_attachment(
        &mut self,
        runtime: &mut VerifiedRuntime,
        network: &str,
        participants: &[(String, String)],
        apps: &[String],
        note: Selection,
    ) -> Result<Attachment, RuntimeError> {
        let pos = participants
            .iter()
            .position(|(_, scope)| scope == &note.scope_id)
            .ok_or(RuntimeError::ScopeDenied)?;
        let text = self.selection_text(runtime, network, &note)?;
        let source = apps[pos].clone();
        if note.revision.get("received").is_some() {
            if note.approved_audience.as_deref() != Some(participants) {
                return Err(RuntimeError::ScopeDenied);
            }
            for ((session, scope), app) in participants.iter().zip(apps) {
                if session.strip_prefix("start:") == Some(app.as_str()) {
                    continue;
                }
                // start_thread has already checked the device and enrolled agent.
                // A paired terminal is never a substitute for a cloud connector.
                if !matches!(app.as_str(), "grok-bot" | "muse-cloud")
                    || !self.agents.connector(session).is_some_and(|binding| {
                        binding.network == network && &binding.scope == scope && &binding.app == app
                    })
                {
                    return Err(RuntimeError::ScopeDenied);
                }
            }
        } else if !valid(&format!("Shared by {source}\n{}", note.text)) {
            return Err(RuntimeError::RequestInvalid);
        }
        Ok(Attachment {
            source: source.clone(),
            received: note.revision.get("received").is_some().then_some(note),
            text,
            saved: BTreeSet::from([source]),
        })
    }

    pub(super) fn check_received_turn(
        &mut self,
        runtime: &mut VerifiedRuntime,
        network: &str,
    ) -> Result<bool, RuntimeError> {
        let thread = self.threads.get(network).ok_or(RuntimeError::ScopeDenied)?;
        let Some(note) = thread.attachment.as_ref().and_then(|a| a.received.clone()) else {
            return Ok(false);
        };
        for (index, participant) in thread
            .participants
            .iter()
            .enumerate()
            .skip(thread.replies.len())
        {
            let (session, scope) = participant;
            if self.agents.single_turn(session) {
                continue;
            }
            let approved = note
                .approved_audience
                .as_ref()
                .and_then(|ids| ids.get(index));
            if approved != Some(participant)
                || !self.agents.connector(session).is_some_and(|binding| {
                    binding.network == network
                        && &binding.scope == scope
                        && binding.device == thread.device
                        && binding.agent == thread.ids[index]
                        && binding.app == thread.apps[index]
                })
            {
                return Err(RuntimeError::ScopeDenied);
            }
        }
        if let Err(error) = self.selection_text(runtime, network, &note) {
            self.end_thread(runtime, network, true);
            return Err(error);
        }
        Ok(true)
    }

    fn selection_text(
        &mut self,
        runtime: &mut VerifiedRuntime,
        network: &str,
        note: &Selection,
    ) -> Result<String, RuntimeError> {
        if note.revision.get("received").is_some() {
            crate::agent_network_local::require_networks(&self.home)
                .map_err(|_| RuntimeError::ScopeDenied)?;
            let scope = self
                .scopes
                .get_mut(&note.scope_id)
                .ok_or(RuntimeError::ScopeDenied)?;
            policy::refresh_scope(&self.home, scope, runtime)?;
            scope.root.revalidate()?;
            if !scope.policy.features.agent_context || scope.app == "dashboard" {
                return Err(RuntimeError::ScopeDenied);
            }
            let current =
                scope
                    .graph
                    .received_notes(runtime, &self.home, network, Some(&note.note_id))?;
            // Resolve the preview by exact source, digest and document ID. Sending
            // the text again can exceed the canonical request limit for Unicode.
            return current
                .iter()
                .find(|doc| note.revision == json!({"received":doc["received"]}))
                .and_then(|doc| doc["text"].as_str())
                .filter(|text| note.text.is_empty() || note.text == *text)
                .map(str::to_owned)
                .ok_or(RuntimeError::ContextStale);
        }
        let detail = self.cluster_notes(runtime, &note.scope_id)?;
        if note.revision != detail["revision"]
            || !detail["notes"].as_array().is_some_and(|docs| {
                docs.iter()
                    .any(|doc| doc["id"] == note.note_id && doc["text"] == note.text)
            })
        {
            return Err(RuntimeError::ContextStale);
        }
        Ok(note.text.clone())
    }

    pub(in super::super) fn thread_notes(
        &mut self,
        runtime: &mut VerifiedRuntime,
        id: &str,
        network: Option<&str>,
    ) -> Result<Value, RuntimeError> {
        let mut detail = self.cluster_notes(runtime, id)?;
        if let Some(network) = network {
            let scope = self.scopes.get(id).ok_or(RuntimeError::ScopeDenied)?;
            let received = scope
                .graph
                .received_notes(runtime, &self.home, network, None)?;
            detail["notes"]
                .as_array_mut()
                .ok_or(RuntimeError::ContextStale)?
                .extend(received);
        }
        Ok(detail)
    }

    fn save_reviewed_note(
        &mut self,
        runtime: &mut VerifiedRuntime,
        id: &str,
        app: &str,
        key: &str,
        copy: &str,
    ) -> Result<Value, RuntimeError> {
        let notes = self.cluster_notes(runtime, id)?;
        let scope = self.scopes.get_mut(id).ok_or(RuntimeError::ScopeDenied)?;
        if scope.app != app || !scope.graph.access().propose {
            return Err(RuntimeError::ScopeDenied);
        }
        if !notes["notes"]
            .as_array()
            .is_some_and(|docs| docs.iter().any(|d| d["text"] == copy))
        {
            let view = "cluster-review";
            // Existing notes may depend on current policy and receipt facts.
            // Keep exactly the sources already allowed by this project's policy.
            scope.graph.create_view(
                runtime,
                view,
                allowed(&scope.sources, &scope.policy),
                &scope.revision,
                true,
            )?;
            let result = save_note(scope, runtime, view, None, key, copy);
            scope.graph.remove_view(runtime, view)?;
            result?;
        }
        Ok(json!({"saved":true}))
    }
    pub(in super::super) fn cluster_notes(
        &mut self,
        runtime: &mut VerifiedRuntime,
        id: &str,
    ) -> Result<Value, RuntimeError> {
        crate::agent_network_local::require_networks(&self.home)
            .map_err(|_| RuntimeError::ScopeDenied)?;
        let scope = self.scopes.get_mut(id).ok_or(RuntimeError::ScopeDenied)?;
        policy_current(&self.home, scope, runtime)?;
        if scope.revoked || !scope.policy.features.agent_context || scope.app == "dashboard" {
            return Err(RuntimeError::ScopeDenied);
        }
        current_sources(scope)?;
        scope
            .graph
            .cluster_notes(allowed(&scope.sources, &scope.policy))
    }
}

pub(super) fn save_note(
    scope: &mut Scope,
    runtime: &mut VerifiedRuntime,
    view: &str,
    expires: Option<Instant>,
    key: &str,
    text: &str,
) -> Result<(), RuntimeError> {
    current_sources(scope)?;
    let context = scope
        .graph
        .compile(runtime, view, "Shared Cluster note", vec![], expires)?;
    let result = scope.graph.propose(runtime, &context, view, key, text)?;
    let proposal = result["proposal_id"]
        .as_str()
        .ok_or(RuntimeError::ContextStale)?;
    let detail = scope.graph.proposal_detail(runtime, proposal)?;
    current_sources(scope)?;
    proposals::check_basis(scope, &detail)?;
    scope.graph.decide_proposal(runtime, proposal, true)?;
    scope.clear_contexts();
    Ok(())
}
