//! A named question can reach only the inbox the owner chose in Guard.
//! A generic question must never start going to a provider after a switch.
use super::*;
use crate::agent_network_local::{
    draft_scope,
    round_inbox::{self, Route},
};
use chrono::{DateTime, Utc};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InboxChoice {
    sender_scope: String,
    #[serde(skip)]
    pub(crate) generation: Option<u64>,
    epoch: u64,
    route: Route,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Grant {
    route: Route,
    epoch: u64,
    pub(super) generation: u64,
    pub(super) sender_scope: String,
    revision: String,
    pub(super) until: DateTime<Utc>,
}

pub(crate) fn approved_generation(home: &Path) -> Result<u64, &'static str> {
    saved(home)
        .ok()
        .flatten()
        .and_then(|c| c.inbox)
        .map(|g| g.generation)
        .ok_or("native_context_assistance_context_scope_denied")
}

impl Grant {
    pub(super) fn current(&self, home: &Path, network: &str) -> bool {
        let now = Utc::now();
        self.until > now
            && self.until <= now + chrono::TimeDelta::hours(1)
            && round_inbox::current(home, network, self.epoch, std::slice::from_ref(&self.route))
    }
}

impl Engine {
    /// An app that already answered no longer holds the question open, so
    /// taking its project back has to stop the apps still answering.
    pub(crate) fn end_questions_from(
        &mut self,
        runtime: &mut VerifiedRuntime,
        scope_id: &str,
    ) -> Result<(), RuntimeError> {
        if !self.answers_from(scope_id) {
            return Ok(());
        }
        self.end_previous_questions(runtime, saved(&self.home).ok().flatten().as_ref())
    }

    fn end_previous_questions(
        &mut self,
        runtime: &mut VerifiedRuntime,
        previous: Option<&Consent>,
    ) -> Result<(), RuntimeError> {
        if let Some(choice) = previous {
            return self.end_app_question(runtime, &choice.network);
        }
        // Stop can erase the choice before it manages to cancel transport.
        let networks: Vec<_> = self
            .threads
            .iter()
            .filter(|(_, t)| t.from_app && !t.ended())
            .map(|(id, _)| id.clone())
            .collect();
        let mut result = Ok(());
        for network in networks {
            result = result.and(self.end_app_question(runtime, &network));
        }
        result
    }

    pub(crate) fn live_inbox_sender(&self, id: &str) -> Result<bool, RuntimeError> {
        let Some(c) = saved(&self.home)? else {
            return Ok(false);
        };
        let Some(grant) = &c.inbox else {
            return Ok(false);
        };
        Ok(
            !self.ask_withheld
                && id == grant.sender_scope
                && self.inbox_sender(&c, grant).is_some(),
        )
    }

    fn inbox_sender(&self, consent: &Consent, grant: &Grant) -> Option<String> {
        let s = self.scopes.get(&grant.sender_scope)?;
        (s.app == "dashboard"
            && !s.revoked
            && s.revision == grant.revision
            && s.root.path() == consent.workspace
            && s.root.identity_digest() == consent.root)
            .then(|| grant.sender_scope.clone())
    }

    /// A person's choice from the approval-gated dashboard route. It can only
    /// name projects that person already opened for these apps.
    pub(super) fn allow_cluster_ask(
        &mut self,
        runtime: &mut VerifiedRuntime,
        network: String,
        device: String,
        workspace: PathBuf,
        apps: Vec<String>,
        inbox: Option<InboxChoice>,
    ) -> Result<Value, RuntimeError> {
        if let Some(choice) = inbox {
            if !apps.is_empty() {
                return Err(RuntimeError::RequestInvalid);
            }
            return self.allow_inbox(runtime, network, device, workspace, choice);
        }
        let names: Vec<_> = apps.iter().map(String::as_str).collect();
        if !(1..=4).contains(&apps.len())
            || names.iter().collect::<BTreeSet<_>>().len() != apps.len()
            || !apps.iter().all(|app| launchable(app))
        {
            return Err(RuntimeError::ScopeDenied);
        }
        let ids = local_app_ids(&self.home, &network, &device, &names)
            .ok_or(RuntimeError::ScopeDenied)?;
        let owner = crate::agent_network_local::draft_scope(&self.home, &network, &device)
            .ok_or(RuntimeError::ScopeDenied)?;
        let root = SourceRoot::inspect(&workspace)?.identity_digest();
        let consent = Consent {
            network,
            device,
            owner,
            workspace,
            root,
            apps,
            ids,
            inbox: None,
        };
        for app in &consent.apps {
            self.answering_scope(&consent, app)
                .ok_or(RuntimeError::ScopeDenied)?;
        }
        self.save_choice(runtime, consent)
    }

    fn save_choice(
        &mut self,
        runtime: &mut VerifiedRuntime,
        consent: Consent,
    ) -> Result<Value, RuntimeError> {
        let before = saved(&self.home)?;
        if before.as_ref() != Some(&consent) {
            self.end_previous_questions(runtime, before.as_ref())?;
        }
        save(&self.home, Some(&consent))?;
        self.ask_withheld = false;
        Ok(json!({"state":"on","apps":consent.apps,"workspace":consent.workspace}))
    }

    pub(super) fn allow_inbox(
        &mut self,
        runtime: &mut VerifiedRuntime,
        network: String,
        device: String,
        workspace: PathBuf,
        choice: InboxChoice,
    ) -> Result<Value, RuntimeError> {
        self.restore_picked(runtime);
        let scope = self
            .scopes
            .get_mut(&choice.sender_scope)
            .ok_or(RuntimeError::ScopeDenied)?;
        policy_current(&self.home, scope, runtime)?;
        scope.root.revalidate()?;
        if scope.revoked || scope.app != "dashboard" || scope.root.path() != workspace {
            return Err(RuntimeError::ScopeDenied);
        }
        let owner = draft_scope(&self.home, &network, &device).ok_or(RuntimeError::ScopeDenied)?;
        let grant = Grant {
            route: choice.route,
            epoch: choice.epoch,
            generation: choice.generation.ok_or(RuntimeError::ScopeDenied)?,
            sender_scope: choice.sender_scope,
            revision: scope.revision.clone(),
            until: Utc::now() + chrono::TimeDelta::hours(1),
        };
        if !grant.current(&self.home, &network) {
            return Err(RuntimeError::ContextStale);
        }
        let consent = Consent {
            network,
            device,
            owner,
            workspace,
            root: scope.root.identity_digest(),
            apps: vec![grant.route.local_label.clone()],
            ids: vec![grant.route.key_id.clone()],
            inbox: Some(grant),
        };
        self.save_choice(runtime, consent)
    }

    pub(super) fn inbox_for_question(
        &mut self,
        runtime: &mut VerifiedRuntime,
        consent: &Consent,
        recipient: Option<&str>,
        generation: Option<u64>,
        follow_up: bool,
    ) -> Result<Option<inbox::Plan>, RuntimeError> {
        let grant = match (&consent.inbox, recipient) {
            (None, None) => return Ok(None),
            (Some(g), Some(name))
                if name == g.route.local_label
                    && !follow_up
                    && generation == Some(g.generation) =>
            {
                g
            }
            _ => return Err(RuntimeError::ScopeDenied),
        };
        // Only a previously picked dashboard folder can send. Never open
        // a project on behalf of the asking process or grant it file access.
        self.restore_picked(runtime);
        let sender_scope = self
            .inbox_sender(consent, grant)
            .ok_or(RuntimeError::ScopeDenied)?;
        Ok(Some(inbox::Plan {
            sender_scope,
            routes: vec![grant.route.clone()],
            epoch: grant.epoch,
            project_brief: None,
            expires: Some(grant.until),
            generation: Some(grant.generation),
        }))
    }
}
