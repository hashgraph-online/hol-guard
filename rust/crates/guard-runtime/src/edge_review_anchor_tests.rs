use super::*;
use guard_policy_snapshot::business_policy::{
    BusinessPolicyBindingV1, BUSINESS_POLICY_BINDING_SCHEMA,
};
use guard_policy_snapshot::{
    EffectiveNativePolicyV3, PolicySnapshotV3, ScopeContractV3, SnapshotIntegrityV3,
    POLICY_SNAPSHOT_INTEGRITY_ALGORITHM, POLICY_SNAPSHOT_SCHEMA,
};
use std::collections::BTreeMap;

fn effective_policy() -> EffectiveNativePolicyV3 {
    EffectiveNativePolicyV3 {
        protection_posture: "protected".into(),
        security_level: "balanced".into(),
        default_action: "review".into(),
        unknown_publisher_action: "review".into(),
        changed_hash_action: "require-reapproval".into(),
        new_network_domain_action: "allow".into(),
        subprocess_action: "allow".into(),
        risk_actions: BTreeMap::new(),
        harness_risk_actions: BTreeMap::new(),
        harness_actions: BTreeMap::new(),
        publisher_actions: BTreeMap::new(),
        artifact_actions: BTreeMap::new(),
        mcp_tool_actions: BTreeMap::new(),
        mcp_provider_actions: BTreeMap::new(),
        mcp_provider_catalog_hash: None,
        sandbox_analysis: "off".into(),
        receipt_redaction_level: "full".into(),
    }
}

pub(super) fn snapshot() -> PolicySnapshotV3 {
    PolicySnapshotV3 {
        schema: POLICY_SNAPSHOT_SCHEMA.into(),
        version: 3,
        generation: 7,
        policy_digest: "a".repeat(64),
        config_digest: "b".repeat(64),
        rule_digest: "c".repeat(64),
        runtime_identity: "d".repeat(64),
        protocol_version: 1,
        mode: "enforce".into(),
        scope_contract: ScopeContractV3 {
            schema: "guard-native-scope.v1".into(),
            kind: "guard-home".into(),
            scope_digest: "e".repeat(64),
            workspace_binding: "request-source".into(),
        },
        effective_policy: effective_policy(),
        command_extensions: None,
        business_policy: None,
        issued_at_ms: 1,
        expires_at_ms: 2,
        integrity: SnapshotIntegrityV3 {
            algorithm: POLICY_SNAPSHOT_INTEGRITY_ALGORITHM.into(),
            key_id: "f".repeat(64),
            mac: "0".repeat(64),
        },
    }
}

/// `envelope` writes a generation file under a fresh guard home; the anchor
/// never reads it, so the fixture only has to clean it up again.
pub(super) struct ReviewRequest(pub(super) GuardHookEnvelopeV2);

impl std::ops::Deref for ReviewRequest {
    type Target = GuardHookEnvelopeV2;

    fn deref(&self) -> &GuardHookEnvelopeV2 {
        &self.0
    }
}

impl Drop for ReviewRequest {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0.source.guard_home);
    }
}

fn review_envelope() -> ReviewRequest {
    ReviewRequest(envelope(
        "PreToolUse",
        serde_json::json!({"tool_name": "bash", "tool_input": {"command": "rm -rf ./build"}}),
    ))
}

pub(super) fn anchor(request: &GuardHookEnvelopeV2, snapshot: &PolicySnapshotV3) -> String {
    review_anchor_digest(request, Some(snapshot)).expect("anchor the reviewed action")
}

/// The whole point of the anchor: the publisher republishes on its own, and an
/// identical retry must still match the approval the user already gave.
#[test]
fn anchor_survives_a_republish_that_decided_nothing() {
    let request = review_envelope();
    let published = snapshot();
    let mut republished = published.clone();
    republished.generation = 31;
    republished.policy_digest = "1".repeat(64);
    republished.config_digest = "2".repeat(64);
    republished.issued_at_ms = 900;
    republished.expires_at_ms = 1_800;
    republished.integrity.mac = "3".repeat(64);
    assert_eq!(anchor(&request, &published), anchor(&request, &republished));
}

/// Observed MCP state accumulates as the agent works. The publisher merges it
/// stricter-wins, so it can only tighten, and a tightening that matters is
/// already applied by the fresh evaluation that runs before any approval is
/// looked up.
#[test]
fn anchor_survives_newly_observed_mcp_state() {
    let request = review_envelope();
    let published = snapshot();
    let mut observed = published.clone();
    observed
        .effective_policy
        .mcp_tool_actions
        .insert("server__fetch".into(), "review".into());
    observed
        .effective_policy
        .mcp_provider_actions
        .insert("server".into(), "review".into());
    observed.effective_policy.mcp_provider_catalog_hash = Some("4".repeat(64));
    assert_eq!(anchor(&request, &published), anchor(&request, &observed));
}

#[test]
fn anchor_changes_when_the_configured_policy_changes() {
    let request = review_envelope();
    let published = snapshot();
    let baseline = anchor(&request, &published);
    let mut denied = published.clone();
    denied.effective_policy.default_action = "block".into();
    assert_ne!(anchor(&request, &denied), baseline);
    let mut harness_denied = published.clone();
    harness_denied
        .effective_policy
        .harness_actions
        .insert("claude-code".into(), "block".into());
    assert_ne!(anchor(&request, &harness_denied), baseline);
    let mut risk_denied = published.clone();
    risk_denied
        .effective_policy
        .risk_actions
        .insert("destructive".into(), "block".into());
    assert_ne!(anchor(&request, &risk_denied), baseline);
    let mut posture = published.clone();
    posture.effective_policy.security_level = "strict".into();
    assert_ne!(anchor(&request, &posture), baseline);
}

#[test]
fn anchor_changes_with_the_runtime_and_scope_it_was_approved_under() {
    let request = review_envelope();
    let published = snapshot();
    let baseline = anchor(&request, &published);
    let mut rules = published.clone();
    rules.rule_digest = "5".repeat(64);
    assert_ne!(anchor(&request, &rules), baseline);
    let mut runtime = published.clone();
    runtime.runtime_identity = "6".repeat(64);
    assert_ne!(anchor(&request, &runtime), baseline);
    let mut mode = published.clone();
    mode.mode = "observe".into();
    assert_ne!(anchor(&request, &mode), baseline);
    let mut scope = published.clone();
    scope.scope_contract.scope_digest = "7".repeat(64);
    assert_ne!(anchor(&request, &scope), baseline);
    let mut business = published.clone();
    business.business_policy = Some(BusinessPolicyBindingV1 {
        schema: BUSINESS_POLICY_BINDING_SCHEMA.into(),
        version: 1,
        default_action: "block".into(),
        rules: Vec::new(),
        source_document_digest: None,
        budgets: None,
    });
    assert_ne!(anchor(&request, &business), baseline);
}

/// `execution_intent_digest` omits these three, so anchoring to it alone would
/// let an approval be consumed under a different guard home or with the
/// external source-ref flag flipped.
#[test]
fn anchor_binds_every_source_field_of_the_approved_request() {
    let published = snapshot();
    let request = review_envelope();
    let baseline = anchor(&request, &published);
    let mut elsewhere = request.clone();
    elsewhere.source.guard_home = format!("{}-other", request.source.guard_home);
    assert_ne!(anchor(&elsewhere, &published), baseline);
    let mut other_home = request.clone();
    other_home.source.home_dir = "/home/other".into();
    assert_ne!(anchor(&other_home, &published), baseline);
    let mut external = request.clone();
    external.source.source_ref_external_allowed = true;
    assert_ne!(anchor(&external, &published), baseline);
    let mut moved = request.clone();
    moved.source.cwd = Some("/workspace/other".into());
    assert_ne!(anchor(&moved, &published), baseline);
    let mut environment = request.clone();
    environment.source.execution_environment = Some(guard_contracts::GuardExecutionEnvironmentV1 {
        path: "/usr/bin:/bin".into(),
        environment_names: vec!["PATH".into()],
        environment_digest: "8".repeat(64),
        home: None,
        git_pager_disabled: false,
        pager_disabled: false,
        xdg_config_home: None,
        git_config_no_system: false,
        ..Default::default()
    });
    assert_ne!(anchor(&environment, &published), baseline);
}

#[test]
fn anchor_binds_the_action_it_was_approved_for() {
    let published = snapshot();
    let request = review_envelope();
    let baseline = anchor(&request, &published);
    let mut other_command = request.clone();
    other_command.raw_payload["tool_input"]["command"] = serde_json::json!("rm -rf /");
    assert_ne!(anchor(&other_command, &published), baseline);
    let mut other_event = request.clone();
    other_event.event = "PostToolUse".into();
    assert_ne!(anchor(&other_event, &published), baseline);
    let mut other_harness = request.clone();
    other_harness.harness = "codex".into();
    assert_ne!(anchor(&other_harness, &published), baseline);
}

#[test]
fn codex_approval_reaches_a_new_bridge_process_and_live_revalidation() {
    let published = snapshot();
    let mut request = review_envelope();
    request.0.harness = "codex".into();
    request.0.raw_payload["session_id"] = serde_json::json!("session-one");
    request.0.raw_payload["tool_use_id"] = serde_json::json!("call-first");
    request.0.raw_payload["guard_remaining_ms"] = serde_json::json!(60_000);
    request.0.raw_payload["guard_codex_browser_wait_process"] =
        serde_json::json!({"pid": 101, "startToken": "first"});
    request.0.raw_payload["guard_codex_browser_wait_timeout_seconds"] = serde_json::json!(120);
    let baseline = anchor(&request, &published);

    let mut retry = request.0.clone();
    retry.raw_payload["tool_use_id"] = serde_json::json!("call-retry");
    retry.raw_payload["guard_remaining_ms"] = serde_json::json!(59_700);
    retry.raw_payload["guard_codex_browser_wait_process"] =
        serde_json::json!({"pid": 102, "startToken": "retry"});
    retry.raw_payload["guard_codex_browser_wait_timeout_seconds"] = serde_json::json!(90);
    assert_eq!(anchor(&retry, &published), baseline);

    // The bridge sends its prepared input to live-decision, before the
    // HTTP transport adds the remaining-time hint.
    let mut completion = request.0.clone();
    completion
        .raw_payload
        .as_object_mut()
        .unwrap()
        .remove("guard_remaining_ms");
    assert_eq!(anchor(&completion, &published), baseline);

    retry.raw_payload["session_id"] = serde_json::json!("session-other");
    assert_ne!(anchor(&retry, &published), baseline);
}

#[test]
fn codex_wait_metadata_is_transport_only_at_the_payload_root() {
    let published = snapshot();
    let mut request = review_envelope();
    request.0.harness = "codex".into();
    let baseline = anchor(&request, &published);
    for key in [
        "guard_remaining_ms",
        "guard_codex_browser_wait_process",
        "guard_codex_browser_wait_timeout_seconds",
    ] {
        let mut argument = request.0.clone();
        argument.raw_payload["tool_input"][key] = serde_json::json!(1);
        assert_ne!(anchor(&argument, &published), baseline, "{key}");
    }
}

/// The model emits a new tool-use block for its retry, so Claude Code stamps
/// the retry with a new `tool_use_id`. The approval the user gave for the
/// command has to reach it, and only it: another command or another session
/// is another action.
#[test]
fn anchor_reaches_a_retry_under_a_new_tool_use_id() {
    let published = snapshot();
    let mut request = review_envelope();
    request.0.raw_payload["session_id"] = serde_json::json!("session-one");
    request.0.raw_payload["tool_use_id"] = serde_json::json!("toolu_first");
    let baseline = anchor(&request, &published);
    let mut retry = request.0.clone();
    retry.raw_payload["tool_use_id"] = serde_json::json!("toolu_retry");
    assert_eq!(anchor(&retry, &published), baseline);
    let mut other_session = retry.clone();
    other_session.raw_payload["session_id"] = serde_json::json!("session-two");
    assert_ne!(anchor(&other_session, &published), baseline);
    let mut other_command = retry.clone();
    other_command.raw_payload["tool_input"]["command"] = serde_json::json!("rm -rf /");
    assert_ne!(anchor(&other_command, &published), baseline);
    // Without a session the call ID is all that ties a retry to its request.
    let mut sessionless = request.0.clone();
    sessionless.raw_payload["session_id"] = serde_json::json!("");
    let mut sessionless_retry = sessionless.clone();
    sessionless_retry.raw_payload["tool_use_id"] = serde_json::json!("toolu_retry");
    assert_ne!(
        anchor(&sessionless_retry, &published),
        anchor(&sessionless, &published)
    );
}

/// Without an authenticated snapshot there is nothing narrower to trust, so
/// the anchor keeps the whole claimed identity rather than widen what a retry
/// may be matched against.
#[test]
fn anchor_without_a_snapshot_keeps_the_claimed_policy_identity() {
    let request = review_envelope();
    let baseline = review_anchor_digest(&request, None).expect("anchor without a snapshot");
    let mut claimed = request.clone();
    claimed.policy_snapshot["policy_digest"] = serde_json::json!("9".repeat(64));
    assert_ne!(
        review_anchor_digest(&claimed, None).expect("anchor without a snapshot"),
        baseline
    );
    assert_ne!(baseline, anchor(&request, &snapshot()));
}

/// Cursor stamps every attempt with a fresh `generation_id` and a fresh
/// `tool_use_id`. Both are the transport's per-attempt identity, so an
/// identical retry inside one conversation has to reach the approval the user
/// already gave, while another command or another session stays another
/// action.
#[test]
fn anchor_reaches_a_cursor_retry_under_a_new_generation_id() {
    let published = snapshot();
    let mut request = review_envelope();
    request.0.harness = "cursor".into();
    request.0.raw_payload["session_id"] = serde_json::json!("conversation-one");
    request.0.raw_payload["generation_id"] = serde_json::json!("generation-first");
    request.0.raw_payload["tool_use_id"] = serde_json::json!("call-first");
    let baseline = anchor(&request, &published);
    let mut retry = request.0.clone();
    retry.raw_payload["generation_id"] = serde_json::json!("generation-retry");
    retry.raw_payload["tool_use_id"] = serde_json::json!("call-retry");
    assert_eq!(anchor(&retry, &published), baseline);
    let mut other_conversation = retry.clone();
    other_conversation.raw_payload["session_id"] = serde_json::json!("conversation-two");
    assert_ne!(anchor(&other_conversation, &published), baseline);
    let mut other_command = retry.clone();
    other_command.raw_payload["tool_input"]["command"] = serde_json::json!("rm -rf /");
    assert_ne!(anchor(&other_command, &published), baseline);
    // Without a conversation the attempt IDs are all that tie a retry to its
    // request, so they stay in the commitment.
    let mut sessionless = request.0.clone();
    sessionless.raw_payload["session_id"] = serde_json::json!("");
    let mut sessionless_retry = sessionless.clone();
    sessionless_retry.raw_payload["generation_id"] = serde_json::json!("generation-retry");
    assert_ne!(
        anchor(&sessionless_retry, &published),
        anchor(&sessionless, &published)
    );
}

/// ZCode spells one tool call as both `tool_use_id` and `toolCallId`, and
/// stamps the turn around it as `turnId`. All three are replaced on every
/// attempt, so an unchanged retry inside one session has to reach the approval
/// the user already gave instead of asking again.
#[test]
fn anchor_reaches_a_zcode_retry_under_new_call_and_turn_ids() {
    let published = snapshot();
    let mut request = review_envelope();
    request.0.harness = "zcode".into();
    request.0.raw_payload["session_id"] = serde_json::json!("session-one");
    request.0.raw_payload["tool_use_id"] = serde_json::json!("call-first");
    request.0.raw_payload["toolCallId"] = serde_json::json!("call-first");
    request.0.raw_payload["turnId"] = serde_json::json!("turn-first");
    let baseline = anchor(&request, &published);
    let mut retry = request.0.clone();
    retry.raw_payload["tool_use_id"] = serde_json::json!("call-retry");
    retry.raw_payload["toolCallId"] = serde_json::json!("call-retry");
    retry.raw_payload["turnId"] = serde_json::json!("turn-retry");
    assert_eq!(anchor(&retry, &published), baseline);
    let mut other_session = retry.clone();
    other_session.raw_payload["session_id"] = serde_json::json!("session-two");
    assert_ne!(anchor(&other_session, &published), baseline);
    let mut other_command = retry.clone();
    other_command.raw_payload["tool_input"]["command"] = serde_json::json!("rm -rf /");
    assert_ne!(anchor(&other_command, &published), baseline);
    // Without a session the attempt IDs are all that tie a retry to its
    // request, so they stay in the commitment.
    let mut sessionless = request.0.clone();
    sessionless.raw_payload["session_id"] = serde_json::json!("");
    let mut sessionless_retry = sessionless.clone();
    sessionless_retry.raw_payload["toolCallId"] = serde_json::json!("call-retry");
    assert_ne!(
        anchor(&sessionless_retry, &published),
        anchor(&sessionless, &published)
    );
}

/// Cursor's real hook payload carries no `session_id` at all: it spells the
/// session `conversation_id`, the field Cursor state is already keyed by. A
/// retry guard that reads only `session_id` never fires for Cursor, so the
/// moving `generation_id` stayed in the commitment and no Cursor approval
/// could be reused.
#[test]
fn anchor_reaches_a_cursor_retry_bound_only_by_conversation_id() {
    let published = snapshot();
    for key in ["conversation_id", "conversationId"] {
        let mut request = review_envelope();
        request.0.harness = "cursor".into();
        request
            .0
            .raw_payload
            .as_object_mut()
            .unwrap()
            .remove("session_id");
        request.0.raw_payload[key] = serde_json::json!("conversation-one");
        request.0.raw_payload["generation_id"] = serde_json::json!("generation-first");
        request.0.raw_payload["tool_use_id"] = serde_json::json!("call-first");
        let baseline = anchor(&request, &published);
        let mut retry = request.0.clone();
        retry.raw_payload["generation_id"] = serde_json::json!("generation-retry");
        retry.raw_payload["tool_use_id"] = serde_json::json!("call-retry");
        assert_eq!(anchor(&retry, &published), baseline);
        let mut other_conversation = retry.clone();
        other_conversation.raw_payload[key] = serde_json::json!("conversation-two");
        assert_ne!(anchor(&other_conversation, &published), baseline);
        let mut other_command = retry.clone();
        other_command.raw_payload["tool_input"]["command"] = serde_json::json!("rm -rf /");
        assert_ne!(anchor(&other_command, &published), baseline);
        // An empty conversation leaves the attempt IDs as the only thing tying
        // a retry to its request, so they stay in the commitment.
        let mut anonymous = request.0.clone();
        anonymous.raw_payload[key] = serde_json::json!("");
        let mut anonymous_retry = anonymous.clone();
        anonymous_retry.raw_payload["generation_id"] = serde_json::json!("generation-retry");
        assert_ne!(
            anchor(&anonymous_retry, &published),
            anchor(&anonymous, &published)
        );
    }
}

/// Only Cursor reads `conversation_id` as its session: another harness keeps
/// its attempt IDs in the commitment when that is the only identifier present.
#[test]
fn anchor_keeps_call_ids_for_another_harness_sending_a_conversation_id() {
    let published = snapshot();
    let mut request = review_envelope();
    request.0.harness = "codex".into();
    request
        .0
        .raw_payload
        .as_object_mut()
        .unwrap()
        .remove("session_id");
    request.0.raw_payload["conversation_id"] = serde_json::json!("conversation-one");
    request.0.raw_payload["tool_use_id"] = serde_json::json!("call-first");
    let baseline = anchor(&request, &published);
    let mut retry = request.0.clone();
    retry.raw_payload["tool_use_id"] = serde_json::json!("call-retry");
    assert_ne!(anchor(&retry, &published), baseline);
}

/// The Gauntlet observer stamps each Oh My Pi hook with a transition probe
/// whose operation id is new on every call. The probe only asks for the
/// receipt back, so an identical retry still reaches the approval, while a
/// probe-shaped field inside the tool input stays part of the action.
#[test]
fn anchor_reaches_a_probed_omp_retry() {
    let published = snapshot();
    let probe = |operation: &str| {
        serde_json::json!({
            "schema": "hol-guard.transition-hook-probe.v1",
            "operation_id": operation,
            "request_id": format!("transition-hook-{}", "0".repeat(32)),
        })
    };
    let mut request = review_envelope();
    request.0.harness = "omp".into();
    request.0.raw_payload["session_id"] = serde_json::json!("session-one");
    request.0.raw_payload["tool_call_id"] = serde_json::json!("call-first");
    request.0.raw_payload["guard_transition_probe"] = probe("11111111-1111-1111-1111-111111111111");
    let baseline = anchor(&request, &published);
    let intent = execution_intent_digest(&request).expect("intent");
    let mut retry = request.0.clone();
    retry.raw_payload["tool_call_id"] = serde_json::json!("call-retry");
    retry.raw_payload["guard_transition_probe"] = probe("22222222-2222-2222-2222-222222222222");
    assert_eq!(anchor(&retry, &published), baseline);
    assert_eq!(execution_intent_digest(&retry).expect("intent"), intent);
    let mut nested = retry.clone();
    nested.raw_payload["tool_input"]["guard_transition_probe"] = probe("3");
    assert_ne!(anchor(&nested, &published), baseline);
}
