//! A discussion is a single ordered round on existing, individually paired connections.
//! Membership is fixed by the dashboard grant. No agent can choose recipients,
//! including one that a person let start a question.
use super::*;
use crate::agent_network_local::local_app_ids;
use crate::context_assistance_agents::{valid_thread_text as valid, Input};
use std::time::Instant;

#[path = "context_assistance_cluster_ask.rs"]
pub(crate) mod ask;
#[path = "context_assistance_inbox_round.rs"]
pub(crate) mod inbox;

#[cfg(unix)]
#[path = "context_assistance_local_round.rs"]
mod local;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Selection {
    scope_id: String,
    revision: Value,
    note_id: String,
    text: String,
    approved_audience: Option<Vec<(String, String)>>,
}

struct Attachment {
    received: Option<Selection>,
    source: String,
    text: String,
    saved: BTreeSet<String>,
}

type ThreadRequest = (
    String,
    Option<(String, String)>,
    Option<inbox::Plan>,
    Option<String>,
    bool,
);

pub(super) struct Conversation {
    inbox: Option<inbox::Round>,
    accepted: Option<(String, String)>,
    id: String,
    device: String,
    ids: Vec<String>,
    participants: Vec<(String, String)>,
    folders: Vec<PathBuf>,
    roots: Vec<String>,
    apps: Vec<String>,
    earlier: Vec<Value>,
    message: String,
    attachment: Option<Attachment>,
    replies: Vec<String>,
    requested: bool,
    from_app: bool,
    receipts_only: bool,
    #[cfg(unix)]
    pending_turns: BTreeMap<String, local::Turn>,
    #[cfg(unix)]
    stopped: local::Stop,
}
#[cfg(unix)]
impl Drop for Conversation {
    fn drop(&mut self) {
        local::cancel(&self.stopped);
    }
}
impl Conversation {
    fn wake(
        &mut self,
        _home: &std::path::Path,
        _sessions: &mut crate::context_assistance_agents::Sessions,
    ) {
        #[cfg(unix)]
        if let Some((session, _)) = self.participants.get(self.replies.len()) {
            if let Some(turn) = self.pending_turns.remove(session) {
                _sessions.start_turn(session);
                let earlier = self.earlier.clone();
                turn.start(
                    _home.to_owned(),
                    self.id.clone(),
                    earlier,
                    self.stopped.clone(),
                );
            }
        }
    }
    // Only a dashboard transcript survives restart. Never restore session
    // identifiers, grants or a right to send from disk.
    fn save_and_wake(
        &mut self,
        home: &std::path::Path,
        network: &str,
        initial: bool,
        sessions: &mut crate::context_assistance_agents::Sessions,
    ) -> Result<(), RuntimeError> {
        let record = json!({"network":network,"device":self.device,"ids":self.ids,"roots":self.roots,"thread":self.dashboard_view(true),"accepted":self.accepted});
        if let Some(accepted) = draft::save_round(home, &record_key(network), record, initial)? {
            self.accepted = Some(accepted);
        }
        self.wake(home, sessions);
        Ok(())
    }
    fn dashboard_view(&self, saving: bool) -> Value {
        let mut view = self.view();
        if let Some(round) = &self.inbox {
            round.describe(&mut view, saving);
            if !saving {
                if let Some((session, _)) = self.participants.get(self.replies.len()) {
                    view["next_inbox_key"] = json!(session.strip_prefix("inbox:"));
                }
            }
        }
        // Received material remains revocable. Never persist it in the transcript.
        if saving && self.has_received_note() {
            view["note"] = Value::Null;
            view["received_attachment"] = json!(true);
        }
        view["folders"] = json!(self.folders);
        view["from_app"] = json!(self.from_app);
        if !self.earlier.is_empty() {
            view["earlier"] = json!(self.earlier);
        }
        if self.requested {
            view["requested"] = json!(true);
        }
        view
    }
    fn view(&self) -> Value {
        let replies: Vec<_> = self
            .apps
            .iter()
            .zip(&self.replies)
            .map(|(app, text)| json!({"app":app,"text":text}))
            .collect();
        let note = self
            .attachment
            .as_ref()
            .map(|a| json!({"from":a.source,"text":a.text}));
        json!({"thread_id":self.id,"participants":self.apps,"message":self.message,"note":note,"replies":replies,"next":self.apps.get(replies.len())})
    }
}
pub(super) fn record_key(network: &str) -> String {
    format!("cluster_round_v1_{:x}", Sha256::digest(network.as_bytes()))
}

#[path = "context_assistance_thread_notes.rs"]
mod notes;
use notes::save_note;
#[path = "context_assistance_thread_history.rs"]
mod history;
pub(super) use history::latest_record;

impl Engine {
    pub(super) fn turn_due(
        &mut self,
        runtime: &mut VerifiedRuntime,
        session: &str,
    ) -> Option<&str> {
        let network = self
            .threads
            .iter()
            .find(|(_, t)| {
                t.participants
                    .get(t.replies.len())
                    .is_some_and(|(s, _)| s == session)
            })
            .map(|(network, _)| network.clone())?;
        self.check_thread(runtime, &network).ok()?;
        self.threads.get(&network).map(|t| t.id.as_str())
    }
    pub(super) fn thread_for(&self, session: &str) -> Option<String> {
        self.threads
            .iter()
            .find(|(_, t)| t.participants.iter().any(|(s, _)| s == session))
            .map(|(n, _)| n.clone())
    }
    pub(super) fn start_thread(
        &mut self,
        runtime: &mut VerifiedRuntime,
        network: String,
        device: String,
        mut participants: Vec<(String, String)>,
        (message, accepted, inboxes, continues, from_app): ThreadRequest,
        attachment: Option<Selection>,
    ) -> Result<Value, RuntimeError> {
        if let Some(plan) = &inboxes {
            if !(1..=2).contains(&plan.routes.len()) {
                return Err(RuntimeError::RequestInvalid);
            }
            participants.splice(
                ..0,
                plan.routes
                    .iter()
                    .map(|r| (format!("inbox:{}", r.key_id), plan.sender_scope.clone())),
            );
        }
        if !(1..=8).contains(&participants.len()) || !valid(&message) {
            return Err(RuntimeError::RequestInvalid);
        }
        self.retire_threads(runtime, true);
        let plain = inboxes.is_none() && attachment.is_none();
        let earlier = history::earlier(self, &network, continues.as_deref(), &participants, plain)?;
        let mut apps = Vec::new();
        let mut folders = Vec::new();
        let mut roots = Vec::new();
        for (session, id) in &participants {
            let scope = self.scopes.get(id).ok_or(RuntimeError::ScopeDenied)?;
            folders.push(scope.root.path().to_owned());
            scope.root.revalidate()?;
            roots.push(scope.root.identity_digest());
            let remote = inboxes
                .as_ref()
                .and_then(|p| p.routes.get(apps.len()))
                .map(|r| format!("inbox:{}", r.local_label));
            let app = remote.as_ref().unwrap_or(&scope.app);
            if apps.contains(app)
                || (!session.starts_with("inbox:")
                    && session.strip_prefix("start:") != Some(app.as_str())
                    && self.thread_for(session).is_some_and(|n| n != network))
            {
                return Err(RuntimeError::ScopeDenied);
            }
            apps.push(app.clone());
        }
        let ids = inbox::team_ids(
            &self.home,
            &network,
            &device,
            &apps.iter().map(String::as_str).collect::<Vec<_>>(),
        )
        .ok_or(RuntimeError::ScopeDenied)?;
        self.agents
            .check_connectors(&network, &device, &participants, &ids)?;
        if self.threads.get(&network).is_some_and(|t| !t.ended()) {
            return Err(RuntimeError::ScopeDenied);
        }
        let id = hex::encode(crate::encrypted_secret_store::random_bytes(32));
        let attachment = attachment
            .map(|note| {
                let n = inboxes.as_ref().map_or(0, |p| p.routes.len());
                if n > 0 && note.approved_audience.as_ref() != Some(&participants) {
                    return Err(RuntimeError::ScopeDenied);
                }
                self.select_attachment(runtime, &network, &participants[n..], &apps[n..], note)
            })
            .transpose()?;
        let inbox = inboxes
            .map(|plan| {
                if attachment.as_ref().is_some_and(|a| a.received.is_some()) {
                    return Err(RuntimeError::ScopeDenied);
                }
                inbox::Round::new(self, &network, &device, &participants, &apps, plan)
            })
            .transpose()?;
        #[cfg(unix)]
        let (participants, local) = {
            let mut participants = participants;
            let mut local = BTreeMap::new();
            for ((session, scope), app) in participants.iter_mut().zip(&apps) {
                if inbox.is_none() && session.strip_prefix("start:") == Some(app.as_str()) {
                    match local::Turn::prepare(self, runtime, scope, app) {
                        Ok((id, turn)) => {
                            session.clone_from(&id);
                            local.insert(id, turn);
                        }
                        Err(error) => {
                            for id in local.keys() {
                                let _ = self.revoke_agent(runtime, id);
                            }
                            return Err(error);
                        }
                    }
                }
            }
            (participants, local)
        };
        let old = self.threads.insert(
            network.clone(),
            Conversation {
                inbox,
                accepted,
                id,
                device,
                ids,
                participants,
                folders,
                roots,
                apps,
                earlier,
                message,
                attachment,
                replies: Vec::new(),
                requested: false,
                from_app,
                receipts_only: false,
                #[cfg(unix)]
                pending_turns: local,
                #[cfg(unix)]
                stopped: Default::default(),
            },
        );
        let result = self.check_thread(runtime, &network).and_then(|()| {
            let t = self
                .threads
                .get_mut(&network)
                .ok_or(RuntimeError::ScopeDenied)?;
            if t.inbox.is_some() {
                t.inbox_prompt()?;
            }
            t.save_and_wake(&self.home, &network, true, &mut self.agents)?;
            Ok(json!({"thread":t.dashboard_view(false)}))
        });
        if result.is_err() {
            self.end_thread(runtime, &network, false);
            if let Some(t) = old {
                self.threads.insert(network, t);
            }
        }
        result
    }
    fn end_thread(&mut self, runtime: &mut VerifiedRuntime, network: &str, preserve: bool) {
        let Some(mut thread) = self.threads.remove(network) else {
            return;
        };
        self.stop_local_turns(runtime, &thread);
        // Losing a waiting reader ends delivery, not the other senders' receipts.
        // Explicit stops, failed starts and replacement rounds discard the session.
        if preserve && thread.has_received_note() && !thread.replies.is_empty() {
            thread.keep_receipts();
            self.threads.insert(network.to_owned(), thread);
        }
    }
    fn stop_local_turns(&mut self, _runtime: &mut VerifiedRuntime, _thread: &Conversation) {
        #[cfg(unix)]
        {
            local::cancel(&_thread.stopped);
            for (id, _) in &_thread.participants {
                if self.agents.single_turn(id) {
                    let _ = self.revoke_agent(_runtime, id);
                }
            }
        }
    }
    fn retire_threads(&mut self, runtime: &mut VerifiedRuntime, starting: bool) {
        let closed: Vec<_> = self
            .threads
            .iter()
            .filter(|(_, t)| {
                // A status poll must not discard the last agent's retry receipt.
                (starting && t.ended())
                    || t.participants.iter().skip(t.replies.len()).any(|(s, id)| {
                        (!t.planned(s, id) && !self.agents.paired(s, id))
                            || self.scopes.get(id).is_none_or(|scope| scope.revoked)
                    })
            })
            .map(|(network, _)| network.clone())
            .collect();
        for network in closed {
            self.end_thread(runtime, &network, !starting);
        }
    }
    pub(super) fn stop_thread(
        &mut self,
        runtime: &mut VerifiedRuntime,
        network: &str,
        thread: &str,
    ) -> Result<Value, RuntimeError> {
        crate::agent_network_local::require_networks(&self.home)
            .map_err(|_| RuntimeError::ScopeDenied)?;
        let t = self
            .threads
            .get_mut(network)
            .ok_or(RuntimeError::ContextStale)?;
        if t.id != thread || t.ended() {
            return Err(RuntimeError::ContextStale);
        }
        if let Some(round) = &mut t.inbox {
            round.stop()?;
        }
        self.end_thread(runtime, network, false);
        Ok(json!({"stopped":true}))
    }
    pub(super) fn thread_status(
        &mut self,
        runtime: &mut VerifiedRuntime,
        network: &str,
    ) -> Result<Value, RuntimeError> {
        crate::agent_network_local::require_networks(&self.home)
            .map_err(|_| RuntimeError::ScopeDenied)?;
        self.retire_threads(runtime, false);
        // Read completed rounds through the same identity check used after
        // restart. A replaced team sees no history, while live senders can
        // still retry an identical reply through take_turn.
        if self.threads.get(network).is_none_or(|t| t.ended()) {
            return Ok(json!({"thread":inbox::previous(self,network)?}));
        }
        self.check_thread(runtime, network)?;
        Ok(json!({"thread":self.threads[network].dashboard_view(false)}))
    }
    pub(super) fn take_turn(
        &mut self,
        runtime: &mut VerifiedRuntime,
        session: &str,
        input: Input,
    ) -> Result<Value, RuntimeError> {
        let network = self.thread_for(session).ok_or(RuntimeError::ScopeDenied)?;
        let retry = self.received_reply_retry(&network, session, &input)?;
        if !retry {
            self.check_thread(runtime, &network)?;
        }
        self.agents.require_live(session, Instant::now())?;
        let t = self
            .threads
            .get_mut(&network)
            .ok_or(RuntimeError::ScopeDenied)?;
        let pos = t
            .participants
            .iter()
            .position(|(s, _)| s == session)
            .ok_or(RuntimeError::ScopeDenied)?;
        // A delayed pickup or reply must never save the next task's brief.
        input.check_turn(&t.id, pos == t.replies.len())?;
        let scope_id = &t.participants[pos].1;
        if pos > t.replies.len() {
            return Err(RuntimeError::ScopeDenied);
        }
        let scope = self
            .scopes
            .get_mut(scope_id)
            .ok_or(RuntimeError::ScopeDenied)?;
        if retry {
            policy::refresh_scope(&self.home, scope, runtime)?;
        } else {
            policy_current(&self.home, scope, runtime)?;
        }
        if scope.revoked
            || !scope.policy.features.agent_context
            || !scope.graph.access().read
            || !scope.graph.access().propose
            || !self.agents.paired(session, scope_id)
        {
            return Err(RuntimeError::ScopeDenied);
        }
        if retry {
            return Ok(json!({"thread_id":t.id,"your_turn":false,"note":null}));
        }
        // Only the exact note previewed in the dashboard grant can be saved.
        // Neither the prompt nor replies are admitted as approved memory.
        if let Some(note) = t
            .attachment
            .as_mut()
            .filter(|n| n.received.is_none() && !n.saved.contains(&t.apps[pos]))
        {
            let copy = format!("Shared by {}\n{}", note.source, note.text);
            save_note(
                scope,
                runtime,
                session,
                Some(self.agents.expires(session)?),
                &format!("cluster:{}", t.id),
                &copy,
            )?;
            note.saved.insert(t.apps[pos].clone());
        }
        if let Input::ReplyClusterThread { arguments, .. } = input {
            if pos == t.replies.len() {
                let requested = t.requested;
                t.requested = false;
                t.replies.push(arguments.text);
                if let Err(error) = t.save_and_wake(&self.home, &network, false, &mut self.agents) {
                    t.requested = requested;
                    t.replies.pop();
                    return Err(error);
                }
            } else if t.replies[pos] != arguments.text {
                return Err(RuntimeError::ScopeDenied);
            }
        }
        if pos == t.replies.len() {
            t.requested = true;
        }
        let mut view = t.participant_view();
        if pos == t.replies.len() {
            // Only the active reader needs its remaining time. This isn't
            // recorded in the transcript or shared with the other participants.
            view["expires_in_seconds"] = json!(self
                .agents
                .expires(session)?
                .saturating_duration_since(Instant::now())
                .as_secs());
        }
        view["your_turn"] = json!(pos == t.replies.len());
        if pos < t.replies.len() && t.has_received_note() {
            view["note"] = Value::Null;
            if t.ended() {
                t.keep_receipts();
            }
        }
        Ok(view)
    }
}
