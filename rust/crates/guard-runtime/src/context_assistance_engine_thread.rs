//! A discussion is a single ordered round on existing, individually paired connections.
//! Membership is fixed by the dashboard grant. No agent can choose recipients.
use super::*;
use crate::agent_network_local::local_app_ids;
use crate::context_assistance_agents::{valid_thread_text as valid, Input};
use std::time::Instant;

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

pub(super) struct Conversation {
    accepted: Option<(String, String)>,
    id: String,
    device: String,
    ids: Vec<String>,
    participants: Vec<(String, String)>,
    folders: Vec<PathBuf>,
    roots: Vec<String>,
    apps: Vec<String>,
    message: String,
    attachment: Option<Attachment>,
    replies: Vec<String>,
    requested: bool,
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
                turn.start(_home.to_owned(), self.id.clone(), self.stopped.clone());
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
        // Received material remains revocable. Never persist it in the transcript.
        if saving && self.has_received_note() {
            view["note"] = Value::Null;
            view["received_attachment"] = json!(true);
        }
        view["folders"] = json!(self.folders);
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

pub(super) fn latest_record(home: &std::path::Path, network: &str) -> Result<Value, RuntimeError> {
    let record = draft::transcript(home, &record_key(network))?;
    if record.is_null() {
        return Ok(Value::Null);
    }
    let apps = record["thread"]["participants"]
        .as_array()
        .ok_or(RuntimeError::ContextStale)?
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()
        .ok_or(RuntimeError::ContextStale)?;
    let device = record["device"].as_str().ok_or(RuntimeError::ScopeDenied)?;
    if record["network"] != network
        || !local_app_ids(home, network, device, &apps)
            .is_some_and(|ids| json!(ids) == record["ids"])
    {
        return Ok(Value::Null);
    }
    Ok(record)
}

fn previous(engine: &Engine, network: &str) -> Result<Value, RuntimeError> {
    let mut record = latest_record(&engine.home, network)?;
    if record.is_null() {
        return Ok(Value::Null);
    }
    let mut thread = record["thread"].take();
    thread["ended"] = json!(true);
    // Resolve fresh dashboard selections only. A path alone can refer to a
    // different directory since the conversation, even with the same app.
    if thread["next"].is_null() {
        let scopes: Option<Vec<_>> = thread["participants"].as_array().and_then(|apps| {
            apps.iter()
                .enumerate()
                .map(|(i, app)| {
                    let folder = std::path::Path::new(thread["folders"][i].as_str()?);
                    let digest = record["roots"][i].as_str()?;
                    let mut matches = engine.scopes.iter().filter(|(_, scope)| {
                        !scope.revoked
                            && app == &scope.app
                            && scope.root.path() == folder
                            && scope.root.identity_digest() == digest
                            && scope.root.revalidate().is_ok()
                    });
                    let (id, _) = matches.next()?;
                    matches.next().is_none().then_some(id)
                })
                .collect()
        });
        if let Some(scopes) = scopes {
            thread["follow_up_scopes"] = json!(scopes);
        }
    }
    Ok(thread)
}

#[path = "context_assistance_thread_notes.rs"]
mod notes;
use notes::save_note;

impl Engine {
    fn check_thread(
        &mut self,
        runtime: &mut VerifiedRuntime,
        network: &str,
    ) -> Result<(), RuntimeError> {
        let received = self.check_received_turn(runtime, network)?;
        let t = self.threads.get(network).ok_or(RuntimeError::ScopeDenied)?;
        let apps: Vec<_> = t.apps.iter().map(String::as_str).collect();
        if local_app_ids(&self.home, network, &t.device, &apps).as_ref() != Some(&t.ids) {
            return Err(RuntimeError::ScopeDenied);
        }
        for ((session, id), app) in t.participants.iter().zip(&t.apps).skip(t.replies.len()) {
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
                || !self.agents.paired(session, id)
            {
                return Err(RuntimeError::ScopeDenied);
            }
        }
        Ok(())
    }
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
        participants: Vec<(String, String)>,
        (message, accepted): (String, Option<(String, String)>),
        attachment: Option<Selection>,
    ) -> Result<Value, RuntimeError> {
        if !(1..=8).contains(&participants.len()) || !valid(&message) {
            return Err(RuntimeError::RequestInvalid);
        }
        self.retire_threads(runtime, true);
        let mut apps = Vec::new();
        let mut folders = Vec::new();
        let mut roots = Vec::new();
        for (session, id) in &participants {
            let scope = self.scopes.get(id).ok_or(RuntimeError::ScopeDenied)?;
            folders.push(scope.root.path().to_owned());
            scope.root.revalidate()?;
            roots.push(scope.root.identity_digest());
            let app = &scope.app;
            if apps.contains(app) || self.thread_for(session).is_some_and(|n| n != network) {
                return Err(RuntimeError::ScopeDenied);
            }
            apps.push(app.clone());
        }
        let ids = local_app_ids(
            &self.home,
            &network,
            &device,
            &apps.iter().map(String::as_str).collect::<Vec<_>>(),
        )
        .ok_or(RuntimeError::ScopeDenied)?;
        self.agents
            .check_connectors(&network, &device, &participants, &ids)?;
        if self
            .threads
            .get(&network)
            .is_some_and(|t| t.replies.len() < t.apps.len())
        {
            return Err(RuntimeError::ScopeDenied);
        }
        let id = hex::encode(crate::encrypted_secret_store::random_bytes(32));
        let attachment = attachment
            .map(|note| self.select_attachment(runtime, &network, &participants, &apps, note))
            .transpose()?;
        #[cfg(unix)]
        let (participants, local) = {
            let mut participants = participants;
            let mut local = BTreeMap::new();
            for ((session, scope), app) in participants.iter_mut().zip(&apps) {
                if session.strip_prefix("start:") == Some(app.as_str()) {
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
                accepted,
                id,
                device,
                ids,
                participants,
                folders,
                roots,
                apps,
                message,
                attachment,
                replies: Vec::new(),
                requested: false,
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
            t.save_and_wake(&self.home, &network, true, &mut self.agents)?;
            Ok(json!({"thread":t.dashboard_view(false)}))
        });
        if result.is_err() {
            self.remove_thread(runtime, &network);
            if let Some(t) = old {
                self.threads.insert(network, t);
            }
        }
        result
    }
    fn remove_thread(&mut self, _runtime: &mut VerifiedRuntime, network: &str) {
        let Some(_thread) = self.threads.remove(network) else {
            return;
        };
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
                (starting && t.replies.len() == t.apps.len())
                    || t.participants.iter().skip(t.replies.len()).any(|(s, id)| {
                        !self.agents.paired(s, id)
                            || self.scopes.get(id).is_none_or(|scope| scope.revoked)
                    })
            })
            .map(|(network, _)| network.clone())
            .collect();
        for network in closed {
            self.remove_thread(runtime, &network);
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
            .get(network)
            .ok_or(RuntimeError::ContextStale)?;
        if t.id != thread || t.replies.len() == t.apps.len() {
            return Err(RuntimeError::ContextStale);
        }
        self.remove_thread(runtime, network);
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
        if self
            .threads
            .get(network)
            .is_none_or(|t| t.replies.len() == t.apps.len())
        {
            return Ok(json!({"thread":previous(self,network)?}));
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
        self.check_thread(runtime, &network)?;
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
        policy_current(&self.home, scope, runtime)?;
        if scope.revoked
            || !scope.policy.features.agent_context
            || !scope.graph.access().read
            || !scope.graph.access().propose
            || !self.agents.paired(session, scope_id)
        {
            return Err(RuntimeError::ScopeDenied);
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
                // A completed turn can acknowledge retries without retaining
                // the received note or requiring it to remain available.
                if t.replies.len() == t.participants.len() && t.has_received_note() {
                    t.attachment = None;
                }
            } else if t.replies[pos] != arguments.text {
                return Err(RuntimeError::ScopeDenied);
            }
        }
        if pos == t.replies.len() {
            t.requested = true;
        }
        let mut view = t.view();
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
        }
        Ok(view)
    }
}
