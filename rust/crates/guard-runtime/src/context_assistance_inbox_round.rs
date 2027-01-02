//! Only an operator-approved round can turn a linked inbox into a participant.
//! Grants stay in this actor. No session, delivery right or password is restored.
use super::*;
use crate::agent_network_local::{
    self as network,
    round_inbox::{self, Route},
};
use std::path::Path;
use std::time::Duration;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Plan {
    pub(super) sender_scope: String,
    pub(super) epoch: u64,
    pub(super) routes: Vec<Route>,
    #[serde(default)]
    pub(super) project_brief: Option<round_inbox::BriefAction>,
    #[serde(skip)]
    pub(super) expires: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(skip)]
    pub(crate) generation: Option<u64>,
}

// Remote participants own their memory on the receiving device. They have no
// local app grant. The dashboard project authorizes outgoing messages only.
pub(super) fn team_ids(
    home: &Path,
    network: &str,
    device: &str,
    apps: &[&str],
) -> Option<Vec<String>> {
    let n = apps
        .iter()
        .take_while(|app| app.starts_with("inbox:"))
        .count();
    let mut ids = if n < apps.len() {
        local_app_ids(home, network, device, &apps[n..])?
    } else {
        network::draft_scope(home, network, device)?;
        Vec::new()
    };
    ids.splice(..0, apps[..n].iter().map(|app| app.to_string()));
    Some(ids)
}

pub(super) struct Round {
    home: PathBuf,
    plan: Plan,
    owner: String,
    revisions: Vec<String>,
    until: chrono::DateTime<chrono::Utc>,
    pending: Option<Delivery>,
    stopping: bool,
    brief_unavailable: bool,
    next_check: Instant,
}

struct Delivery {
    message: String,
    effect: Value,
    worker: Option<std::thread::JoinHandle<u16>>,
    delivered: bool,
}

impl Drop for Round {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

impl Round {
    pub(super) fn stop(&mut self) -> Result<(), RuntimeError> {
        self.stopping = true;
        // The relay deadline is this same instant rounded down to seconds.
        // Once it passes an unsent approval cannot be spent and may be pruned.
        let expired = chrono::Utc::now().timestamp() >= self.until.timestamp();
        if let Some(p) = self.pending.as_ref().filter(|p| !p.delivered && !expired) {
            self.next_check = Instant::now() + Duration::from_secs(4);
            round_inbox::cancel(&self.home, &p.effect)?;
        }
        self.pending = None;
        Ok(())
    }

    pub(super) fn new(
        engine: &Engine,
        network: &str,
        device: &str,
        participants: &[(String, String)],
        apps: &[String],
        plan: Plan,
    ) -> Result<Self, RuntimeError> {
        let n = plan.routes.len();
        if plan.generation.is_none()
            || !(1..=2).contains(&n)
            || n > participants.len()
            || plan.routes.iter().any(|r| {
                plan.routes
                    .iter()
                    .filter(|other| {
                        other.key_id == r.key_id
                            || other.uaid == r.uaid
                            || other.local_label == r.local_label
                    })
                    .count()
                    != 1
            })
        {
            return Err(RuntimeError::ScopeDenied);
        }
        for (i, ((session, scope), app)) in participants.iter().zip(apps).enumerate() {
            let valid = match plan.routes.get(i) {
                Some(route) => {
                    app.strip_prefix("inbox:") == Some(route.local_label.as_str())
                        && scope == &plan.sender_scope
                        && session.strip_prefix("inbox:") == Some(route.key_id.as_str())
                }
                None => {
                    cfg!(unix)
                        && matches!(app.as_str(), "codex" | "omp")
                        && session.strip_prefix("start:") == Some(app.as_str())
                }
            };
            if !valid {
                return Err(RuntimeError::ScopeDenied);
            }
        }
        let owner =
            network::draft_scope(&engine.home, network, device).ok_or(RuntimeError::ScopeDenied)?;
        let revisions = participants
            .iter()
            .map(|(_, id)| id)
            .map(|id| {
                engine
                    .scopes
                    .get(id)
                    .map(|s| s.revision.clone())
                    .ok_or(RuntimeError::ScopeDenied)
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            home: engine.home.clone(),
            owner,
            revisions,
            until: plan
                .expires
                .unwrap_or_else(|| chrono::Utc::now() + chrono::TimeDelta::hours(1)),
            plan,
            pending: None,
            stopping: false,
            brief_unavailable: false,
            next_check: Instant::now(),
        })
    }

    pub(super) fn check(
        &self,
        home: &Path,
        scopes: &mut BTreeMap<String, Scope>,
        t: &Conversation,
        network: &str,
        runtime: &mut VerifiedRuntime,
    ) -> Result<(), RuntimeError> {
        if chrono::Utc::now() >= self.until
            || network::draft_scope(home, network, &t.device).as_ref() != Some(&self.owner)
            || !round_inbox::current(home, network, self.plan.epoch, &self.plan.routes)
        {
            return Err(RuntimeError::ContextStale);
        }
        for (i, (_, id)) in t.participants.iter().enumerate() {
            // Every cloud turn uses the same sender, already checked at index zero.
            if i > 0 && i < self.plan.routes.len() {
                continue;
            }
            let app = if i == 0 { "dashboard" } else { &t.apps[i] };
            let scope = scopes.get_mut(id).ok_or(RuntimeError::ScopeDenied)?;
            policy_current(home, scope, runtime)?;
            scope.root.revalidate()?;
            if scope.revoked
                || self.revisions.get(i) != Some(&scope.revision)
                || scope.app != app
                || t.roots[i] != scope.root.identity_digest()
            {
                return Err(RuntimeError::ScopeDenied);
            }
        }
        Ok(())
    }

    pub(super) fn describe(&self, view: &mut Value, saving: bool) {
        if let Some(action) = self.plan.project_brief {
            view["project_brief"] = json!(action);
            view["brief_unavailable"] = json!(self.brief_unavailable);
        }
        if saving {
            view["inbox_selection"] = json!({
                "scope":self.owner, "epoch":self.plan.epoch, "routes":self.plan.routes
            });
        }
        view["inbox_names"] = json!(self
            .plan
            .routes
            .iter()
            .map(|r| &r.local_label)
            .collect::<Vec<_>>());
        if !saving && view["next"].is_string() {
            view["inbox_until"] = json!(self.until.to_rfc3339());
            if let Some(p) = &self.pending {
                view["relayed"] = json!(p.delivered);
            }
        }
    }
}

// Only suggest the exact inboxes of a completed round on the same account.
// The next send still needs a fresh review and current project grants.
pub(super) fn restore_selection(home: &Path, network: &str, device: &str, thread: &mut Value) {
    let Some(selection) = thread
        .as_object_mut()
        .and_then(|o| o.remove("inbox_selection"))
    else {
        return;
    };
    if !thread["follow_up_scopes"].is_array() {
        return;
    }
    if let Some(owner) = network::draft_scope(home, network, device) {
        if selection["scope"] == owner {
            thread["previous_inboxes"] = json!({
                "epoch":selection["epoch"], "routes":selection["routes"]
            });
        }
    }
}

pub(super) fn previous(engine: &Engine, network: &str) -> Result<Value, RuntimeError> {
    let mut record = latest_record(&engine.home, network)?;
    if record.is_null() {
        return Ok(Value::Null);
    }
    let mut thread = record["thread"].take();
    thread["ended"] = json!(true);
    // Resolve fresh dashboard selections only. A path alone can refer to a
    // different directory since the conversation, even with the same app.
    // An unfinished follow-up can still go back to the rounds before it.
    if thread["next"].is_null() || thread["earlier"].is_array() {
        let scopes: Option<Vec<_>> = thread["participants"].as_array().and_then(|apps| {
            apps.iter()
                .enumerate()
                .map(|(i, app)| {
                    let app = app.as_str()?;
                    let app = if app.starts_with("inbox:") {
                        "dashboard"
                    } else {
                        app
                    };
                    let folder = std::path::Path::new(thread["folders"][i].as_str()?);
                    let digest = record["roots"][i].as_str()?;
                    let mut matches = engine.scopes.iter().filter(|(_, scope)| {
                        !scope.revoked
                            && app == scope.app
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
    if let Some(device) = record["device"].as_str() {
        restore_selection(&engine.home, network, device, &mut thread);
    }
    Ok(thread)
}

impl Conversation {
    pub(super) fn inbox_prompt(&self) -> Result<Vec<Value>, RuntimeError> {
        let round = self.inbox.as_ref().ok_or(RuntimeError::ScopeDenied)?;
        round_inbox::prompt(
            self.participant_view(),
            &round.plan.routes,
            round.plan.project_brief,
            &self.roots,
            &self.ids,
        )
    }

    // Preserve dashboard labels only in the local transcript.
    pub(super) fn participant_view(&self) -> Value {
        let mut view = self.view();
        if let Some(round) = &self.inbox {
            for i in 0..round.plan.routes.len() {
                let name = json!(format!("Participant {}", i + 1));
                view["participants"][i] = name.clone();
                if i < self.replies.len() {
                    view["replies"][i]["app"] = name;
                } else if i == self.replies.len() {
                    view["next"] = name;
                }
            }
        }
        view
    }

    pub(super) fn planned(&self, session: &str, id: &str) -> bool {
        self.inbox.is_some()
            && (session.starts_with("inbox:") || session.starts_with("start:"))
            && self
                .participants
                .iter()
                .any(|(s, p)| s == session && p == id)
    }
}

impl Engine {
    pub(in super::super) fn awaiting_answer(&self, package: &str) -> bool {
        self.threads.values().any(|t| {
            t.inbox
                .as_ref()
                .and_then(|r| r.pending.as_ref())
                .is_some_and(|p| package.strip_prefix("answer-") == Some(p.message.as_str()))
        })
    }

    pub(in super::super) fn advance_inboxes(&mut self, runtime: &mut VerifiedRuntime) {
        let due: Vec<_> = self
            .threads
            .iter()
            .filter_map(|(network, t)| {
                let round = t.inbox.as_ref()?;
                t.participants.get(t.replies.len())?;
                (round.next_check <= Instant::now()).then(|| network.clone())
            })
            .collect();
        for network in due {
            if let Some(round) = self
                .threads
                .get_mut(&network)
                .and_then(|t| t.inbox.as_mut())
                .filter(|r| r.stopping)
            {
                // A failed journal write must never resume the round.
                if round.stop().is_ok() {
                    self.end_thread(runtime, &network, false);
                }
                continue;
            }
            if self.advance_one(runtime, &network).is_err() {
                self.end_thread(runtime, &network, false);
            }
        }
    }

    fn advance_one(
        &mut self,
        runtime: &mut VerifiedRuntime,
        network: &str,
    ) -> Result<(), RuntimeError> {
        self.check_thread(runtime, network)?;
        let t = self
            .threads
            .get_mut(network)
            .ok_or(RuntimeError::ScopeDenied)?;
        let i = t.replies.len();
        let (session, scope) = &t.participants[i];
        let planned = t.planned(session, scope);
        t.inbox
            .as_mut()
            .ok_or(RuntimeError::ScopeDenied)?
            .next_check = Instant::now() + Duration::from_secs(4);
        if !planned {
            return Ok(());
        }
        let round = t.inbox.as_ref().ok_or(RuntimeError::ScopeDenied)?;
        let Some(route) = round.plan.routes.get(i) else {
            // Reserve a local process only after the slower scheduled agents finish.
            #[cfg(unix)]
            {
                let scope = t.participants[i].1.clone();
                let app = t.apps[i].clone();
                let (id, turn) = local::Turn::prepare(self, runtime, &scope, &app)?;
                let t = self
                    .threads
                    .get_mut(network)
                    .ok_or(RuntimeError::ScopeDenied)?;
                t.participants[i].0.clone_from(&id);
                t.pending_turns.insert(id, turn);
                t.wake(&self.home, &mut self.agents);
                return Ok(());
            }
            #[cfg(not(unix))]
            return Err(RuntimeError::ScopeDenied);
        };
        if let Some(pending) = &round.pending {
            if let Some(reply) = round_inbox::answer(
                &self.home,
                network,
                round.plan.epoch,
                route,
                &pending.message,
                "answer-v1",
            )? {
                let round_inbox::Answer::Reply(reply) = reply else {
                    round.plan.project_brief.ok_or(RuntimeError::ScopeDenied)?;
                    let inbox = t.inbox.as_mut().ok_or(RuntimeError::ScopeDenied)?;
                    inbox.brief_unavailable = true;
                    match t.save_and_wake(&self.home, network, false, &mut self.agents) {
                        Ok(()) => self.end_thread(runtime, network, false),
                        Err(RuntimeError::ContextStale) => (),
                        Err(error) => return Err(error),
                    }
                    return Ok(());
                };
                t.replies.push(reply);
                match t.save_and_wake(&self.home, network, false, &mut self.agents) {
                    Ok(()) => t.inbox.as_mut().ok_or(RuntimeError::ScopeDenied)?.pending = None,
                    Err(RuntimeError::ContextStale) => {
                        // A concurrent draft write held the lock. Read the same answer again.
                        t.replies.pop();
                    }
                    Err(error) => return Err(error),
                }
                return Ok(());
            }
        } else {
            let question = t.inbox_prompt()?;
            let envelope = round_inbox::question(
                &self.home,
                network,
                route,
                &question,
                &round
                    .until
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            )?;
            if envelope.epoch != round.plan.epoch {
                return Err(RuntimeError::ContextStale);
            }
            let message = envelope.message_id.clone();
            let scope = round.plan.sender_scope.clone();
            let address = route.uaid.clone();
            let generation = round.plan.generation.ok_or(RuntimeError::ScopeDenied)?;
            let approval =
                self.approve_network_context_send(runtime, &scope, generation, &address, envelope)?;
            let effect = json!({"effect":"Submit","binding":approval["binding"]});
            self.threads
                .get_mut(network)
                .and_then(|t| t.inbox.as_mut())
                .ok_or(RuntimeError::ScopeDenied)?
                .pending = Some(Delivery {
                message,
                effect,
                worker: None,
                delivered: false,
            });
        }
        let round = self
            .threads
            .get_mut(network)
            .and_then(|t| t.inbox.as_mut())
            .ok_or(RuntimeError::ScopeDenied)?;
        let pending = round.pending.as_mut().ok_or(RuntimeError::ScopeDenied)?;
        if pending
            .worker
            .as_ref()
            .is_some_and(|worker| worker.is_finished())
        {
            let worker = pending.worker.take().ok_or(RuntimeError::ContextStale)?;
            match worker.join() {
                Ok(200) => pending.delivered = true,
                Ok(429 | 503) => {
                    round.next_check += Duration::from_secs(60);
                    return Ok(());
                }
                _ => return Err(RuntimeError::ContextStale),
            }
        }
        if !pending.delivered && pending.worker.is_none() {
            let home = self.home.clone();
            let effect = pending.effect.clone();
            let message = pending.message.clone();
            pending.worker = Some(
                std::thread::Builder::new()
                    .name("cluster-inbox".into())
                    .spawn(move || {
                        let (status, reply) = network::hook_effect(&home, &effect);
                        if status == 200
                            && (reply["dispatch"]["message_id"] != message
                                || reply["dispatch"]["state"] == "expired")
                        {
                            return 409;
                        }
                        status
                    })
                    .map_err(|_| RuntimeError::Busy)?,
            );
        }
        Ok(())
    }
}
