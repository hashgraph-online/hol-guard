//! Native worker boundary. None of the context, review, or pack handles are
//! wire types. A Cluster message can only select a pending proposal.
use super::*;
use guard_context_assistance::{
    BrokerExecutionReview, BrokerSubmission, ContextFence, RetainedBrokerContext, RuntimeActor,
};
use guard_contracts::ApprovalGateGrantWireV1;
use guard_policy_snapshot::{canonical_json_bytes, digest_bytes};
use guard_swarm::{Launch, RunLimits};

pub(crate) struct LocalReview {
    pub review_id: String,
    pub expires: std::time::Instant,
    pub scope: String,
    pub workspace_id: String,
    pub generation: u64,
    pub root: std::path::PathBuf,
    pub fence: ContextFence,
    pub pack_digest: String,
    pub context: RetainedBrokerContext,
    pub submission: BrokerSubmission,
    pub review: BrokerExecutionReview,
}

fn limits(work: &WorkRecord) -> Result<RunLimits, Answer> {
    let request = &work.request;
    request.validate().map_err(|_| conflict())?;
    let deadline =
        chrono::DateTime::parse_from_rfc3339(&request.deadline_at).map_err(|_| conflict())?;
    if request.budget_units > 86_400 || deadline <= chrono::Utc::now() {
        return Err(conflict());
    }
    Ok(RunLimits {
        budget_seconds: request.budget_units,
        deadline_ms: deadline
            .timestamp_millis()
            .try_into()
            .map_err(|_| conflict())?,
    })
}

pub(crate) struct Proposal {
    work: WorkRecord,
    limits: RunLimits,
    key: LaunchKey,
    pub effect: String,
}

impl Proposal {
    pub fn pack(&self) -> &str {
        &self.work.request.capability_pack_digest
    }

    pub fn payload(&self, launch: &Launch, local: &LocalReview) -> Value {
        json!({"tool_name":"hol-guard.networks.launch","tool_input":{
            "request":self.work.request,"origin":self.work.origin,"launch":launch,"effect":self.effect,
            "generation":local.generation,"snapshot":local.context.brief().snapshot_id,
            "review":local.review,"review_id":local.review_id
        }})
    }
}

pub(crate) fn proposal(
    home: &Path,
    id: &str,
    launch: &Launch,
    workspace_id: &str,
    generation: u64,
    executing: bool,
) -> Result<Proposal, Answer> {
    gate(home)?;
    let _lock = locked()?;
    let state = load(home);
    proposal_for_state(&state, id, launch, workspace_id, generation, executing)
}

pub(in crate::agent_network_local) fn proposal_for_state(
    state: &State,
    id: &str,
    launch: &Launch,
    workspace_id: &str,
    generation: u64,
    executing: bool,
) -> Result<Proposal, Answer> {
    use guard_contracts::{AgentNetworkApprovalBindingV1, AgentNetworkHookEffectV1 as Hook};
    let work = &state.work[find(state, id)?];
    let origin = work.origin.as_ref().ok_or_else(conflict)?;
    if work.state != "awaiting_approval" || !origin.current(state, workspace_id) {
        return Err(conflict());
    }
    let limits = limits(work)?;
    let key = match work.request.mode.as_str() {
        "plan" => launch.bounded_plan_receipt_key(limits),
        "run" => launch.bounded_receipt_key(limits),
        _ => return Err(conflict()),
    }
    .map_err(|_| conflict())?;
    let effect = launch::effect(work, &key)?;
    let binding = AgentNetworkApprovalBindingV1 {
        schema_version: guard_contracts::AGENT_NETWORK_HOOK_SCHEMA_V1.into(),
        network_id: origin.network_id().into(),
        recipient_key_id: state.device_key_id.clone(),
        capability_digest: work.request.capability_pack_digest.clone(),
        content_class: "work-request-v1".into(),
        policy_generation: generation,
        effect_digest: effect.clone(),
    };
    let hook = if executing {
        Hook::Execute(binding)
    } else {
        Hook::Delegation(binding)
    };
    if guard_hook_core::review_agent_network_effect(&hook).decision != "allow" {
        return Err((403, json!({"error":"work_hook_denied"})));
    }
    Ok(Proposal {
        work: work.clone(),
        limits,
        key,
        effect,
    })
}

pub(crate) fn review_digest(payload: &Value) -> Result<String, Answer> {
    Ok(digest_bytes(
        &canonical_json_bytes(payload).map_err(|_| conflict())?,
    ))
}

fn verify(actual: &str, expected: &Value) -> Result<(), Answer> {
    if review_digest(expected)? != actual {
        return Err((403, json!({"error":"work_approval_mismatch"})));
    }
    Ok(())
}

pub(crate) fn launch_reviewed(
    home: &Path,
    store: &crate::policy_store::PolicySnapshotStore,
    actor: &RuntimeActor<crate::context_assistance_engine::Engine>,
    id: &str,
    launch: Launch,
    local: LocalReview,
    approval: ApprovalGateGrantWireV1,
) -> Result<Answer, Answer> {
    gate(home)?;
    store
        .require_guard_home(home.to_str().ok_or_else(conflict)?)
        .map_err(|_| conflict())?;
    let current = || {
        std::time::Instant::now() < local.expires
            && store.network_dispatch_generation() == Ok(local.generation)
    };
    let service = store.swarm().network_executor();
    let snapshot = service.snapshot().map_err(|_| conflict())?;
    if launch.epoch != snapshot.epoch
        || Path::new(&launch.workspace) != local.root
        || !local.fence.is_current()
        || !actor.status().execution_handoff_verified
        || !current()
    {
        return Err(conflict());
    }
    let proposed = proposal(
        home,
        id,
        &launch,
        &local.workspace_id,
        local.generation,
        true,
    )?;
    if proposed.pack() != local.pack_digest {
        return Err(conflict());
    }
    verify(&approval.subject, &proposed.payload(&launch, &local))?;
    let planning = proposed.work.request.mode == "plan";
    let Proposal {
        limits,
        key,
        effect,
        ..
    } = proposed;
    let intent = format!("1220{effect}");
    // Only SDK operations run on the actor. A queue timeout must never
    // leave the approval or the process launch running in the background.
    let effect_id = effect.clone();
    let sdk_intent = intent.clone();
    let scope = local.scope;
    let root = local.root;
    let pack = local.pack_digest;
    // The admission survives actor restarts. Only the live scope handle is ephemeral.
    let workspace = local.workspace_id.clone();
    let (context, bound, review, scope, root, pack) = actor
        .call(move |runtime, engine| {
            engine.check_network_work_scope(runtime, &scope, &workspace, &root, &pack)?;
            let bound = runtime.bind_broker_execution(
                &local.context,
                &local.submission,
                &effect_id,
                &sdk_intent,
                &local.review,
            )?;
            Ok((local.context, bound, local.review, scope, root, pack))
        })
        .map_err(|_| conflict())?;
    gate(home)?;
    if !local.fence.is_current() || !current() {
        return Err(conflict());
    }
    crate::approval_gate_consumers::consume_network_launch(
        home,
        &approval,
        &approval.subject,
        &local.review_id,
    )
    .map_err(|_| (403, json!({"error":"work_approval_denied"})))?;
    let grant = review_digest(&json!(approval))?;
    let workspace = local.workspace_id.clone();
    let ticket = actor
        .call(move |runtime, engine| {
            engine.check_network_work_scope(runtime, &scope, &workspace, &root, &pack)?;
            runtime.take_broker_execution(&context, bound, &review)
        })
        .map_err(|_| conflict())?;
    if ticket.effect_id() != effect || ticket.intent_digest() != intent {
        return Err(conflict());
    }
    let handoff = digest_bytes(&canonical_json_bytes(&ticket.metadata()).map_err(|_| conflict())?);
    gate(home)?;
    reserve_checked(
        home,
        id,
        key.clone(),
        &effect,
        &grant,
        &handoff,
        |state, origin| {
            actor.is_active()
                && local.fence.is_current()
                && origin.current(state, &local.workspace_id)
        },
    )?;
    // Until launch is called we know nothing started. Close this exact
    // reservation even if the operator just disabled Clusters.
    if let Err(denial) = gate(home) {
        refused_before_start(home, id, &key)?;
        return Err(denial);
    }
    if !actor.is_active() || !local.fence.is_current() || !current() {
        return refused_before_start(home, id, &key);
    }
    #[cfg(unix)]
    let outcome = service.launch_bounded_with_fallback(
        launch,
        limits,
        planning,
        crate::swarm_op::desktop_launcher,
    );
    #[cfg(not(unix))]
    let outcome = if planning {
        service.launch_bounded_plan(launch, limits)
    } else {
        service.launch_bounded(launch, limits)
    };
    // Only these errors precede worker registration. On any ambiguity,
    // including a lost reply, continue with receipt lookup only.
    // A request ID owned by another fingerprint also makes receipt lookup
    // return swarm_request_conflict. Never adopt that other run.
    if matches!(outcome, Err("swarm_request_conflict")) {
        return refused_before_start(home, id, &key);
    }
    if matches!(
        outcome,
        Err("swarm_cli_missing"
            | "swarm_workspace_invalid"
            | "swarm_work_expired"
            | "swarm_run_limit"
            | "swarm_request_limit")
    ) && matches!(service.launch_observation(&key), Ok(None))
    {
        return refused_before_start(home, id, &key);
    }
    recover(home, id, |key| {
        service
            .launch_receipt(key)
            .ok()
            .flatten()
            .ok_or_else(|| (503, json!({"error":"work_launch_unconfirmed"})))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_is_exact_and_budget_never_silently_clamps() {
        let dir = tempfile::tempdir().unwrap();
        super::super::tests::proposal(dir.path(), "peer-check");
        let mut work = load(dir.path()).work.remove(0);
        assert_eq!(limits(&work).unwrap().budget_seconds, 12);
        let expected = json!({"tool_name":"hol-guard.networks.launch","tool_input":{
            "request":work.request,"origin":work.origin,"launch":{"task":"local"}
        }});
        let mut actual = expected.clone();
        let commitment = review_digest(&expected).unwrap();
        verify(&commitment, &actual).unwrap();
        actual["tool_input"]["launch"]["task"] = json!("different");
        assert!(verify(&commitment, &actual).is_err());
        work.request.budget_units = 86401;
        assert!(limits(&work).is_err());
        work.request.budget_units = 1;
        work.request.mode = "other".into();
        assert!(limits(&work).is_err());
    }
}
