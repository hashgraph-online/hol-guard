//! A local launch draft is never selected by remote content. Keep one
//! review per project and surrender it before processing an approval.
use super::*;
use crate::agent_network_local::network_host::{self, LocalReview};
use guard_context_assistance::{
    BrokerAnswerClaim, BrokerAnswerPolicy, BrokerClaimReview, BrokerExecutionReview,
    BrokerReviewVerdict,
};
use guard_swarm::Launch;
use std::time::{Duration, Instant};

const VIEW: &str = "network-dispatch";

pub(super) struct Candidate {
    work_id: String,
    launch: Launch,
    local: LocalReview,
}

impl Engine {
    pub(crate) fn connect_cluster_peers(
        &mut self,
        runtime: &mut VerifiedRuntime,
        task_coordination: bool,
        task_introductions: bool,
        written_replies: bool,
        request_id: &str,
        scope_id: &str,
        network: &str,
        epoch: u64,
        routes: &[crate::agent_network_local::round_inbox::Route; 2],
        generation: u64,
    ) -> Result<Value, RuntimeError> {
        use crate::agent_network_local::round_inbox;
        self.restore_picked(runtime);
        let scope = self
            .scopes
            .get_mut(scope_id)
            .ok_or(RuntimeError::ScopeDenied)?;
        policy_current(&self.home, scope, runtime)?;
        if scope.revoked || scope.app != "dashboard" {
            return Err(RuntimeError::ScopeDenied);
        }
        if request_id.len() != 36
            || !request_id.is_ascii()
            || (task_introductions && !task_coordination)
            || (written_replies && !task_introductions)
        {
            return Err(RuntimeError::RequestInvalid);
        }
        // Preserve retries for grants created before new tasks were supported.
        let permission = if written_replies {
            json!("written_replies")
        } else if task_introductions {
            json!("introduce_tasks")
        } else {
            json!(task_coordination)
        };
        let key = hex::encode(Sha256::digest(
            json!([network, epoch, routes, generation, request_id, permission]).to_string(),
        ));
        let now = chrono::Utc::now();
        scope.peer_permissions.retain(|_, v| {
            v["expires_at"]
                .as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .is_some_and(|t| t > now)
        });
        if let Some(saved) = scope.peer_permissions.get(&key) {
            return Ok(saved.clone());
        }
        if scope.peer_permissions.len() >= 64 {
            return Err(RuntimeError::Busy);
        }
        let [a, b] = round_inbox::introductions(
            &self.home,
            network,
            epoch,
            routes,
            scope_id,
            task_coordination,
            task_introductions,
            written_replies,
        )?;
        let expires_at = a.expires_at.clone();
        let first =
            self.approve_network_context_send(runtime, scope_id, generation, &routes[0].uaid, a)?;
        let second = self
            .approve_network_context_send(runtime, scope_id, generation, &routes[1].uaid, b)
            .inspect_err(|_| {
                let _ = round_inbox::cancel(&self.home, &first);
            })?;
        let result = json!({"approvals":[first,second],"expires_at":expires_at});
        self.scopes
            .get_mut(scope_id)
            .ok_or(RuntimeError::ScopeDenied)?
            .peer_permissions
            .insert(key, result.clone());
        Ok(result)
    }

    pub(crate) fn approve_network_context_send(
        &mut self,
        runtime: &mut VerifiedRuntime,
        scope_id: &str,
        policy_generation: u64,
        recipient_uaid: &str,
        envelope: guard_contracts::AgentNetworkCiphertextEnvelopeV1,
    ) -> Result<Value, RuntimeError> {
        self.restore_picked(runtime);
        self.expire_notes(runtime)?;
        let scope = self
            .scopes
            .get_mut(scope_id)
            .ok_or(RuntimeError::ScopeDenied)?;
        policy_current(&self.home, scope, runtime)?;
        if scope.revoked || scope.app != "dashboard" {
            return Err(RuntimeError::ScopeDenied);
        }
        crate::agent_network_local::approve_context_envelope(
            &self.home,
            scope_id,
            policy_generation,
            recipient_uaid,
            envelope,
        )
    }

    pub(super) fn expire_network_reviews(&mut self) {
        for scope in self.scopes.values_mut() {
            if scope.network_review.as_ref().is_some_and(|review| {
                review.local.expires <= Instant::now() || !review.local.fence.is_current()
            }) {
                scope.network_review = None;
            }
        }
    }

    pub(crate) fn prepare_network_work(
        &mut self,
        runtime: &mut VerifiedRuntime,
        scope_id: String,
        work_id: String,
        launch: Launch,
        generation: u64,
    ) -> Result<Value, RuntimeError> {
        if !runtime.status().execution_handoff_verified {
            return Err(RuntimeError::HandshakeFailed);
        }
        self.restore_picked(runtime);
        self.expire_notes(runtime)?;
        let scope = self
            .scopes
            .get_mut(&scope_id)
            .ok_or(RuntimeError::ScopeDenied)?;
        scope.network_review = None;
        let workspace_id = scope
            .graph
            .network_workspace_id()
            .ok_or(RuntimeError::ScopeDenied)?
            .to_owned();
        let proposal = network_host::proposal(
            &self.home,
            &work_id,
            &launch,
            &workspace_id,
            generation,
            false,
        )
        .map_err(|_| RuntimeError::ContextStale)?;
        let root = PathBuf::from(&launch.workspace);
        self.check_network_work_scope(runtime, &scope_id, &workspace_id, &root, proposal.pack())?;
        let scope = self
            .scopes
            .get_mut(&scope_id)
            .ok_or(RuntimeError::ScopeDenied)?;
        scope.reserve_context();
        scope.action_context = None;
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce).map_err(|_| RuntimeError::RequestInvalid)?;
        // The claim describes the host's observation exclusively. Neither
        // task text nor the peer's evidence becomes a supported statement.
        let text = format!("Guard observed a pending work request with local launch effect {} and verified capability digest {}.", proposal.effect, proposal.pack());
        scope.graph.replace_source(
            runtime,
            "guard:action",
            vec![ContextDocument {
                id: "guard-network-launch".into(),
                start_line: 1,
                text: text.clone(),
            }],
        )?;
        scope.graph.create_view(
            runtime,
            VIEW,
            BTreeSet::from(["guard:action".into()]),
            &scope.revision,
            false,
        )?;
        let Context::Shared(context) = scope.graph.compile(
            runtime,
            VIEW,
            "pending work request local launch effect",
            vec!["guard-network-launch".into()],
            None,
        )?
        else {
            return Err(RuntimeError::ScopeDenied);
        };
        let citations = context
            .brief()
            .citations
            .iter()
            .map(|c| {
                if c["source"] != "guard:action" {
                    return Err(RuntimeError::ScopeDenied);
                }
                c["node_id"]
                    .as_str()
                    .map(str::to_owned)
                    .ok_or(RuntimeError::RequestInvalid)
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
        let submission = runtime.submit_broker_answer(
            &context,
            vec![BrokerAnswerClaim {
                text,
                citations: citations.into_iter().collect(),
                confidence_bps: Some(10_000),
            }],
        )?;
        let review = BrokerExecutionReview {
            authority_revision: proposal.effect.clone(),
            reviews: submission
                .review_keys()
                .iter()
                .map(|key| BrokerClaimReview {
                    claim_key: key.clone(),
                    verdict: BrokerReviewVerdict::Supported,
                    reviewed_counterevidence: vec![],
                })
                .collect(),
            policy: BrokerAnswerPolicy::default(),
        };
        let local = LocalReview {
            scope: scope_id,
            workspace_id,
            generation,
            root,
            pack_digest: proposal.pack().into(),
            fence: scope.epoch.fence(),
            context,
            submission,
            review,
            review_id: hex::encode(nonce),
            expires: Instant::now() + Duration::from_secs(120),
        };
        let payload = proposal.payload(&launch, &local);
        let digest =
            network_host::review_digest(&payload).map_err(|_| RuntimeError::RequestInvalid)?;
        let result = json!({"review_id":local.review_id,"review_digest":digest,
            "expires_in_seconds":120,"launch":launch,"effect":proposal.effect});
        scope.network_review = Some(Candidate {
            work_id,
            launch,
            local,
        });
        Ok(result)
    }

    pub(crate) fn take_network_review(
        &mut self,
        scope_id: &str,
        review_id: &str,
    ) -> Result<(String, Launch, LocalReview), RuntimeError> {
        self.expire_network_reviews();
        let scope = self
            .scopes
            .get_mut(scope_id)
            .ok_or(RuntimeError::ScopeDenied)?;
        if scope
            .network_review
            .as_ref()
            .is_none_or(|candidate| candidate.local.review_id != review_id)
        {
            return Err(RuntimeError::ContextStale);
        }
        let candidate = scope
            .network_review
            .take()
            .ok_or(RuntimeError::ContextStale)?;
        Ok((candidate.work_id, candidate.launch, candidate.local))
    }
}
