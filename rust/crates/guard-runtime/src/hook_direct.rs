//! Answer a hook in the resident when the daemon would return the edge
//! verdict unchanged.
//!
//! The daemon path derives the workspace, checks daemon state the snapshot
//! does not carry, builds the edge envelope and, for most verdicts, returns the
//! edge's harness response verbatim. This operation repeats that path for the
//! shapes where the daemon adds nothing, in a workspace the current snapshot
//! settled, while the publisher's ACK still holds: a Codex or Claude Code
//! `PreToolUse` allow or terminal block, any `PreToolUse` verdict in Watch,
//! any reviewed `PostToolUse` of those harnesses, and a reviewed
//! `UserPromptSubmit` with its receipt, for Codex always and for Claude Code
//! in Watch, and a Cursor `PreToolUse` or `UserPromptSubmit` its hook client
//! renders as it would the daemon's answer.
//! The bounded bridge harnesses, Grok among them, are answered as Codex is.
//! An Oh My Pi `PostToolUse` also carries the structured output mediation the
//! daemon would attach, resolved from the managed-policy view the publisher
//! bound.
//! The daemon never changes those responses. Every other request, and every
//! `PreToolUse` verdict the daemon turns into an approval or a repair link,
//! defers so the caller takes the daemon path, which is unchanged; a
//! reviewed `PreToolUse` outside Watch, Cursor's included, is answered from a
//! saved decision, an approve-once or the approval inbox where
//! `hook_direct_saved_decision.rs` reproduces the daemon. A Claude
//! Code or ZCode sandbox requirement outside Watch is routed to
//! contained execution as the daemon routes it, once the daemon has bound
//! its sink command, and defers without one. While custom extension
//! block rules exist, an allowed `PreToolUse` whose command launches a local
//! CLI reads that CLI's grant as the daemon does and, when the grant blocks
//! it, answers with the daemon's block, including the unverified block when
//! the grant answer cannot be trusted. A launch the daemon rejects as
//! malformed and a catalog read failure still defer.
//!
//! The daemon also records evidence after it answers. An answer is returned
//! only once that evidence is queued for the daemon to drain.

use crate::policy_store::PolicySnapshotStore;
use edge::{
    budget_bound_reason, budget_bound_review, direct_event, post_tool_answer, pre_tool_answer,
    prompt_answer, reviewed_edge, shell_action,
};
use guard_contracts::{
    GuardExecutionEnvironmentV1, GuardHookEnvelopeV2, GuardHookSourceMetadataV2,
    GUARD_HOOK_ENVELOPE_V2_SCHEMA,
};
pub(crate) use names::DIRECT_HARNESSES;
use names::{
    CLAUDE_CODE, CURSOR, EVENT_NAME_FIELDS, GROK, OPENCODE, POST_TOOL_EVENT_NAMES, POST_TOOL_USE,
    PRE_TOOL_EVENT_NAMES, PRE_TOOL_USE, QODER, USER_PROMPT_EVENT_NAMES, USER_PROMPT_SUBMIT, ZCODE,
};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
#[cfg(all(test, unix))]
use workspace::normalized_workspace;
use workspace::{expanduser, normpath, settled_directory, workspace_candidate};

pub(crate) const HOOK_DIRECT_FEATURE: &str = "hook-direct-v1";
pub(crate) const HOOK_DIRECT_DEADLINE_AT_FEATURE: &str = "hook-direct-deadline-at-v1";
/// The resident accepts the sink command that routes a sandbox requirement.
pub(crate) const HOOK_DIRECT_CONTAINED_ROUTE_FEATURE: &str = "hook-direct-contained-route-v1";
/// Advertised once the resident answers a Claude PermissionRequest from the
/// session's notice, verified and marked seen with the bound integrity key.
pub(crate) const HOOK_DIRECT_PERMISSION_NOTICE_FEATURE: &str = "hook-direct-permission-notice-v1";
/// The resident answers a reviewed `PreToolUse` from a saved exact-action
/// decision when the binding carries what the daemon reads it with.
pub(crate) const HOOK_DIRECT_SAVED_DECISION_FEATURE: &str = "hook-direct-saved-decision-v1";
/// The resident queues a connector-setup review itself when the binding says
/// the daemon's evidence drain raises its desktop setup notice.
pub(crate) const HOOK_DIRECT_CONNECTOR_NOTICE_FEATURE: &str = "hook-direct-connector-notice-v1";
/// The resident queues a direct tool answer's command activity behind
/// its receipt when the binding says the daemon's evidence drain skips it.
pub(crate) const HOOK_DIRECT_ACTIVITY_RECORD_FEATURE: &str = "hook-direct-activity-record-v1";
/// The resident takes the bound managed-policy view, resolves an Oh My Pi
/// `PostToolUse`'s structured output mediation from it, and answers the hook
/// with the mediation the edge attaches on the daemon path.
pub(crate) const HOOK_DIRECT_STRUCTURED_OUTPUT_FEATURE: &str = "hook-direct-structured-output-v1";
const TRANSITION_PROBE_FIELD: &str = "guard_transition_probe";
pub(crate) const EXECUTION_ENVIRONMENT_FIELD: &str = "guard_execution_environment";
/// The desktop notice for a connector-setup review the resident queued: the
/// stored request id and the CLI's name, which the evidence drain raises.
pub(crate) const CONNECTOR_NOTICE_FIELD: &str = "connector_setup_notice";
const ENCRYPTED_PAYLOAD_FIELD: &str = "guard_payload_ref";
const SOURCE_REFERENCE_FIELD: &str = "guard_source_ref";
/// The model-visible content an Oh My Pi `PostToolUse` carries, which
/// structured output mediation scans.
pub(crate) const STRUCTURED_OUTPUT_FIELD: &str = "structured_output_json";
const PAYLOAD_REFERENCE_FIELDS: [&str; 2] = [ENCRYPTED_PAYLOAD_FIELD, SOURCE_REFERENCE_FIELD];
/// The daemon's budget when the caller sends none, and its upper bound.
pub(crate) const DEFAULT_DEADLINE_BUDGET_MS: u64 = 2_500;
pub(crate) const MAX_DEADLINE_BUDGET_MS: u64 = 9_000;

#[path = "hook_direct_request.rs"]
mod request;
pub(crate) use request::{
    evaluate, reply_variants, request_plan, HookDirectRequestV1, HOOK_DIRECT_RESULT_SCHEMA,
};

/// Whether this resident still runs the executable on disk. Bridges reach a
/// resident by its executable path, so after an update replaces that file a
/// resident still running the old image must leave hooks to the daemon. Once
/// superseded it stays so, without hashing the new file on every hook.
pub(crate) fn runtime_current() -> bool {
    static SUPERSEDED: AtomicBool = AtomicBool::new(false);
    if SUPERSEDED.load(Ordering::Relaxed) {
        return false;
    }
    let current = crate::resident_state::runtime_digest()
        .is_ok_and(|digest| !crate::resident_state::runtime_superseded(&digest));
    if !current {
        SUPERSEDED.store(true, Ordering::Relaxed);
    }
    current
}

fn answer(
    request: HookDirectRequestV1,
    policy_store: &PolicySnapshotStore,
    worker_route: &mut Option<&'static str>,
) -> Result<Value, HookDirectDefer> {
    // The deadline every bounded step of this hook shares, as the daemon
    // starts its own when the request arrives.
    let started = Instant::now();
    let caller_waits_for_budget = request.deadline_budget_ms.is_some();
    let requested_deadline_budget_ms = request
        .deadline_budget_ms
        .unwrap_or(DEFAULT_DEADLINE_BUDGET_MS)
        .clamp(1, MAX_DEADLINE_BUDGET_MS);
    let deadline_budget_ms = request
        .deadline_at_unix_micros
        .map(|deadline| {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |duration| duration.as_micros() as u64);
            let remaining = deadline.saturating_sub(now) / 1_000;
            requested_deadline_budget_ms.min(remaining.max(1))
        })
        .unwrap_or(requested_deadline_budget_ms);
    if !DIRECT_HARNESSES.contains(&request.harness.as_str()) {
        return Err(HookDirectDefer::HarnessUnsupported);
    }
    if !runtime_current() {
        return Err(HookDirectDefer::RuntimeSuperseded);
    }
    let handoff_payload = crate::context_assistance_prompt::uses_pretool_handoff(&request.harness)
        .then(|| request.payload.clone());
    let Value::Object(mut payload) = request.payload else {
        return Err(HookDirectDefer::PayloadUnsupported);
    };
    let Some(event) = direct_event(&payload)? else {
        return lifecycle::answer(
            &request.harness,
            &request.guard_home,
            &payload,
            policy_store,
        );
    };
    if (request.lifecycle_only || !request.emergency_safe_only)
        && request.harness == CLAUDE_CODE
        && event == POST_TOOL_USE
    {
        let settlement = lifecycle::claude_question_answer(
            &request.guard_home,
            request.home_dir.as_deref(),
            &payload,
            started + Duration::from_millis(deadline_budget_ms),
        );
        // A failed settlement can have reached the store. Continue with
        // ordinary review without repeating the transaction or taking a
        // saved grant. Early deferrals above still need the lifecycle call.
        if request.include_worker_continuation
            && *worker_route == Some(crate::hook_worker_route::QUESTION)
        {
            *worker_route = Some(crate::hook_worker_route::after_lifecycle(
                crate::hook_worker_route::QUESTION,
            ));
        }
        if let Some(answer) = settlement? {
            return Ok(json!({"harness_response": answer}));
        }
    }
    if request.lifecycle_only {
        return Err(HookDirectDefer::LifecycleUnsettled);
    }
    let pre_tool = event == PRE_TOOL_USE;
    let cursor_harness = request.harness == CURSOR;
    if payload.contains_key(TRANSITION_PROBE_FIELD) {
        // A probe carries a request identity only the daemon assigns.
        return Err(HookDirectDefer::TransitionProbe);
    }
    let cursor_route = if cursor_harness && pre_tool {
        cursor::route(&payload)?
    } else {
        cursor::Route::Review
    };
    // The edge refuses an encrypted payload reference and reviews a source
    // reference only after a tool ran, reading the file as the daemon does.
    if payload.contains_key(ENCRYPTED_PAYLOAD_FIELD)
        || (payload.contains_key(SOURCE_REFERENCE_FIELD) && event != POST_TOOL_USE)
    {
        return Err(HookDirectDefer::PayloadUnsupported);
    }
    let structured_mediation = pi::structured_mediation(&request.harness, event);
    let source_ref_external_allowed = pi::source_ref_external_allowed(&request.harness);
    payload.remove("hook_env");
    // The daemon records the payload without `hook_env`, and with the
    // execution environment present even when the caller sent none.
    let mut evidence_payload = payload.clone();
    evidence_payload
        .entry(EXECUTION_ENVIRONMENT_FIELD)
        .or_insert(Value::Null);
    let stamped_environment = payload
        .get(EXECUTION_ENVIRONMENT_FIELD)
        .filter(|value| value.is_object())
        .cloned();
    let execution_environment = match payload.remove(EXECUTION_ENVIRONMENT_FIELD) {
        None | Some(Value::Null) => None,
        Some(value @ Value::Object(_)) => Some(
            serde_json::from_value::<GuardExecutionEnvironmentV1>(value)
                .map_err(|_| HookDirectDefer::ExecutionEnvironmentInvalid)?,
        ),
        Some(_) => return Err(HookDirectDefer::ExecutionEnvironmentInvalid),
    };

    let request_home = match request.home_dir {
        // The daemon sends the `home` query as the caller spelled it. The
        // lane normalizes that spelling here so the binding's own home below
        // decides whether this is the home the lane was published for. It is
        // settled lexically, the way the daemon settles a home: asking the
        // filesystem to canonicalize it would refuse a home that simply is
        // not mounted on this host, which is a verdict the daemon never
        // reaches. A spelling that cannot be normalized defers, and the
        // daemon path refuses and audits it there.
        Some(home_dir) => {
            let bound = policy_store
                .direct_lane_home_dir()
                .ok_or(HookDirectDefer::BindingIncomplete)?;
            normpath(&expanduser(&home_dir, &bound)?)?
        }
        None => policy_store
            .direct_lane_home_dir()
            .ok_or(HookDirectDefer::BindingIncomplete)?,
    };
    let candidate = workspace_candidate(&payload, request.workspace.as_deref(), &request_home)?
        .ok_or(HookDirectDefer::WorkspaceMissing)?;
    let workspace = settled_directory(&candidate)?;
    let _producer = policy_store.direct_evidence().track_producer();
    // A bridge that has seen the daemon fail asks only about the ratified
    // emergency-safe profile; nothing else is answered on that pass. The
    // home and workspace are settled first so a call the profile continues
    // is recorded the way every direct answer is.
    if request.emergency_safe_only {
        return emergency_safe::answer(
            &request.harness,
            &request.guard_home,
            &request_home,
            &workspace,
            pre_tool,
            &evidence_payload,
            policy_store,
        );
    }
    let (snapshot, binding) = policy_store
        .admit_direct_hook_or_subdirectory(&workspace)
        .map_err(HookDirectDefer::Lane)?;
    // The edge resolves what the managed policy requires of this hook's
    // structured output from the view the daemon sends. The resident resolves
    // the same thing from the view the publisher bound, and mediates once the
    // edge has decided; without a resolvable view it has nothing to mediate
    // against and leaves the hook to the daemon.
    let structured_resolution = structured_mediation
        .then(|| pi::resolution(&request.harness, binding.structured_output_config.as_ref()))
        .map(|resolution| resolution.ok_or(HookDirectDefer::StructuredMediation))
        .transpose()?;

    let home_dir = binding
        .home_dir
        .as_deref()
        .ok_or(HookDirectDefer::BindingIncomplete)?;
    if home_dir != request_home {
        return Err(HookDirectDefer::HomeMismatch);
    }
    // The daemon checks custom block rules against an allowed `PreToolUse`.
    let mut custom_rules = binding
        .local_cli_block_rules
        .ok_or(HookDirectDefer::BindingIncomplete)?;
    // The binding is only as fresh as its last publish, while the daemon reads
    // the rules and the managed installs from the store before every hook.
    // A change saved since then lives only in the store, so read it there
    // too. An unreadable store counts as holding rules, as a failed daemon
    // probe does.
    let command = pre_tool
        .then(|| crate::local_store_read::pre_tool_command(&payload))
        .flatten();
    let store = crate::local_store_read::hook_store_probe(
        Path::new(&request.guard_home),
        &request.harness,
        command,
    )
    .map_err(|_| HookDirectDefer::LocalCliRules)?;
    if store.harness_unmanaged {
        // The daemon passes such a hook through and leaves the harness its
        // own permission flow; a direct answer would replace that flow.
        return Err(HookDirectDefer::HarnessUnmanaged);
    }
    custom_rules |= store.local_cli_block_rules;
    // A per-harness override wins over the snapshot mode in both directions.
    // The publisher leaves the map out when no harness carries an override
    // (`binding_with_harness_postures`), so an absent map reads as no
    // override rather than an incomplete binding, which is what
    // `recording_only_for_binding` answers for the same input.
    let posture = binding
        .harness_postures
        .as_ref()
        .and_then(|postures| postures.get(&request.harness));
    let recording_only = match posture {
        Some(posture) => posture == "watch",
        None => snapshot.mode == "observe",
    };
    // A stop or a pause is the user's own order, so Watch holds the call too.
    let recording_only = recording_only
        && !(pre_tool
            && crate::browser_live::hook::held(
                Path::new(&request.guard_home),
                &request.harness,
                &payload,
            )
            .is_some());
    // A saved or Guard Cloud block on this exact command is the daemon's to
    // apply, ahead of the edge's allow and any saved allow; Watch only
    // records it.
    let exact_command_block = store.exact_command_block && !recording_only;
    if !binding.accepts_evidence() {
        return Err(HookDirectDefer::EvidenceUndrained);
    }
    // The resident owns the direct evidence write. A binding that advertises
    // a drain without the daemon's store source would hand records back to a
    // Python fallback, so refuse the lane until the native writer contract is
    // complete.
    if policy_store.direct_lane_writer_source().is_none() {
        return Err(HookDirectDefer::EvidenceUndrained);
    }
    // Cursor's route probe and the sink it rewrote a call into are answered
    // without evidence: the daemon records neither.
    let cursor_probe = match cursor_route {
        cursor::Route::Review => None,
        route => {
            let scope = cursor::Scope::new(
                &workspace,
                &request_home,
                &request.guard_home,
                binding.contained_sink_command.as_deref(),
            )?
            .with_native_sink();
            if route == cursor::Route::Sink {
                return cursor::admit_sink(&payload, &scope);
            }
            if let Some(allow) = cursor::unreviewed_probe(&payload, &scope, recording_only) {
                return Ok(allow);
            }
            Some(scope)
        }
    };

    // Only a `PreToolUse` under custom rules reads its payload after the edge,
    // with the execution environment the hook stamped: its launch resolves
    // with the agent's `PATH`.
    let rule_payload = (pre_tool && custom_rules).then(|| {
        let mut rule_payload = payload.clone();
        if let Some(stamp) = stamped_environment.as_ref() {
            rule_payload.insert(EXECUTION_ENVIRONMENT_FIELD.to_owned(), stamp.clone());
        }
        rule_payload
    });
    // Claude Code, ZCode, Grok and Qoder apply `updatedInput`, so the daemon
    // routes their sandbox requirements to contained execution with the sink
    // command it binds. Guard's OpenCode plugin applies it for the calls it
    // marks.
    let contained = pre_tool
        && ([CLAUDE_CODE, ZCODE, GROK, QODER].contains(&request.harness.as_str())
            || (request.harness == OPENCODE
                && crate::hook_payload_facts_op::applies_updated_input(&payload)));
    let sink_command = binding.contained_sink_command.clone().filter(|_| contained);
    let guard_home = request.guard_home.clone();
    // The daemon reads a reviewed `PreToolUse` against the exact-action
    // decisions the user saved once no custom grant applies to its command,
    // which the saved-decision read checks against the store it reads.
    let saved_payload = (pre_tool && !recording_only).then(|| payload.clone());
    let saved_decision_payload = payload.clone();
    let envelope = GuardHookEnvelopeV2 {
        schema: GUARD_HOOK_ENVELOPE_V2_SCHEMA.to_owned(),
        request_id: None,
        harness: request.harness.clone(),
        event: event.to_owned(),
        raw_payload: Value::Object(payload),
        deadline_budget_ms: Some(deadline_budget_ms),
        policy_generation: snapshot.generation,
        policy_snapshot: json!({
            "generation": snapshot.generation,
            "policy_digest": snapshot.policy_digest,
            "runtime_identity": snapshot.runtime_identity,
        }),
        source: GuardHookSourceMetadataV2 {
            cwd: Some(workspace.clone()),
            home_dir: request_home.clone(),
            guard_home: request.guard_home,
            source_ref_external_allowed,
            execution_environment,
        },
        recording_only,
        local_cli_rules: None,
        observe_local_cli: false,
        record_receipt: false,
        record_activity: false,
        post_tool_evidence_ack: false,
        record_pre_tool_activity: false,
        structured_output_config: None,
        containment_sink: None,
    };
    let (edge, fence_wait) = fence::evaluate(envelope, policy_store)?;
    if pre_tool && !recording_only {
        saved_decision::site_grant::forget_unless_browser_review(
            &request.harness,
            &saved_decision_payload,
            &guard_home,
            &edge,
        );
        let launch = saved_decision::review_request::browser::HookLaunch {
            workspace: Some(&workspace),
            home_dir: Some(&request_home),
        };
        saved_decision::site_grant::hand_over_allowed(
            &request.harness,
            &saved_decision_payload,
            &guard_home,
            launch,
            &edge,
        );
    }
    // The bridge gives the resident about a second. A Git read probe or an
    // extension check that runs out of it holds the command for review. The
    // daemon reaches the same review when the checkout really runs a helper,
    // but with several times the budget it settles what a busy host only made
    // slow. Cursor's route probe is held the same way, and its plain allow
    // would be final: the shell check after it cannot rewrite the call.
    if event == PRE_TOOL_USE && !recording_only {
        if let Some(defer) = budget_bound_review(&edge) {
            return Err(defer);
        }
    }
    if let Some(scope) = cursor_probe {
        return Ok(cursor::probe_answer(&edge, &evidence_payload, &scope));
    }
    let exact_command_response = if exact_command_block && shell_action(&edge) {
        let edge_answer = reviewed_edge(&edge, PRE_TOOL_USE)?;
        let result = edge_answer
            .get("result")
            .and_then(Value::as_object)
            .ok_or(HookDirectDefer::SavedDecision)?;
        let context = saved_decision::Context {
            harness: &request.harness,
            payload: &saved_decision_payload,
            recorded_payload: &evidence_payload,
            workspace: &workspace,
            home_dir: &request_home,
            guard_home: &guard_home,
            binding: &binding,
            hint: None,
        };
        saved_decision::exact_command_block_response(&context, result)?
    } else {
        None
    };
    // Removed again unless the answer that runs it is returned.
    let mut snapshot = None;
    let mut answered = match event {
        // Watch never pauses or repairs a call: the daemon records the
        // edge's non-blocking response for every verdict, as the drain does.
        PRE_TOOL_USE if recording_only && !cursor_harness => reviewed_edge(&edge, PRE_TOOL_USE)?,
        PRE_TOOL_USE => match (
            if cursor_harness {
                cursor::answer(&edge, recording_only)
            } else {
                pre_tool_answer(&edge, contained && sink_command.is_none())
            },
            saved_payload.as_ref(),
        ) {
            (Err(HookDirectDefer::NotAllow), Some(_)) if exact_command_response.is_some() => {
                let mut answer = reviewed_edge(&edge, PRE_TOOL_USE)?;
                answer["harness_response"] = exact_command_response.clone().unwrap();
                answer
            }
            // The daemon returns a saved decision's response as is.
            (Err(HookDirectDefer::NotAllow), Some(payload)) => {
                let hint = saved_decision::HintScope {
                    policy_store,
                    deadline: started + Duration::from_millis(deadline_budget_ms),
                };
                let context = saved_decision::Context {
                    harness: &request.harness,
                    payload,
                    recorded_payload: &evidence_payload,
                    workspace: &workspace,
                    home_dir: &request_home,
                    guard_home: &guard_home,
                    binding: &binding,
                    hint: Some(&hint),
                };
                saved_decision::answer(&edge, &context)?
            }
            (passed, _) => {
                let mut answered = passed?;
                if let Some(response) = exact_command_response.clone() {
                    answered["harness_response"] = response;
                } else if let Some(command) = sink_command.as_deref() {
                    let target = contained::SinkTarget {
                        command,
                        harness: &request.harness,
                        guard_home: &guard_home,
                        home_dir: &request_home,
                        workspace: &workspace,
                    };
                    if let Some((routed, written)) =
                        contained::route(&answered["harness_response"], &evidence_payload, &target)?
                    {
                        answered["harness_response"] = routed;
                        snapshot = Some(written);
                    }
                }
                #[cfg(unix)]
                if exact_command_response.is_none() {
                    let context = saved_decision::Context {
                        harness: &request.harness,
                        payload: &saved_decision_payload,
                        recorded_payload: &evidence_payload,
                        workspace: &workspace,
                        home_dir: &request_home,
                        guard_home: &guard_home,
                        binding: &binding,
                        hint: None,
                    };
                    saved_decision::root_grant::attach(&mut answered["harness_response"], &context);
                }
                answered
            }
        },
        POST_TOOL_USE => post_tool_answer(&edge)?,
        _ => prompt_answer(&edge)?,
    };
    // Not part of the hook's answer: the drain raises it with the evidence.
    let connector_notice = answered
        .as_object_mut()
        .and_then(|fields| fields.remove(CONNECTOR_NOTICE_FIELD));
    if let Some(resolution) = structured_resolution {
        let result = answered["result"].clone();
        // The edge's own receipt, which the daemon mediates against once it
        // has recorded it; the resident queues it for the same drain.
        let receipt = answered.get("receipt").cloned().unwrap_or(Value::Null);
        let content = evidence_payload
            .get(STRUCTURED_OUTPUT_FIELD)
            .cloned()
            .unwrap_or(Value::Null);
        let deadline = started + Duration::from_millis(deadline_budget_ms);
        let context = pi::Mediation {
            harness: &request.harness,
            resolution: &resolution,
            result: &result,
            receipt: &receipt,
            content: &content,
            recording_only,
            deadline,
        };
        // Readmitting the workspace settles an ACK the publisher may still be
        // writing, which is a wait of its own. That wait is capped by the
        // deadline, and past the deadline it can no longer change the answer,
        // so the recheck reports no binding and `mediate_finish` withholds on
        // the deadline it has already missed.
        let refresh = || {
            if Instant::now() >= deadline {
                return Value::Null;
            }
            policy_store
                .admit_direct_hook_or_subdirectory_by(&workspace, deadline)
                .ok()
                .and_then(|(_, refreshed)| {
                    pi::resolution(
                        &request.harness,
                        refreshed.structured_output_config.as_ref(),
                    )
                })
                .map_or(Value::Null, |refreshed| pi::resolved_binding(&refreshed))
        };
        if let Some(mediation) = pi::mediate(&context, refresh) {
            answered["harness_response"]["structured_content_mediation"] = mediation;
        }
    }
    // The daemon checks its rules, and observes the command line, against its
    // own home and environment, which it published with the binding. The
    // resident's own carry no `PATH`.
    let daemon_environment = binding
        .exact_action_environment
        .as_ref()
        .map(|environment| &environment.0);
    let daemon_home = daemon_environment.and_then(saved_decision::review_request::expanded_home);
    let launch_env = daemon_environment
        .zip(daemon_home.as_deref())
        .map(|(env, user_home)| local_cli::LaunchEnv { user_home, env });
    let rule_check = local_cli::RuleCheck {
        payload: rule_payload.as_ref(),
        harness: &request.harness,
        workspace: &workspace,
        home_dir: &request_home,
        guard_home: &guard_home,
        recording_only,
        launch_env,
    };
    // Only a pre-tool allow that neither routes the call nor replays a saved
    // response may leave the shim a host receipt.
    #[cfg(unix)]
    let mut host_receipt =
        (pre_tool && !recording_only && snapshot.is_none() && exact_command_response.is_none())
            .then(|| crate::shell_receipt::allowed_call(&evidence_payload, answered.get("result")))
            .flatten();
    #[cfg(unix)]
    let mut file_tool_write_allowed = pre_tool
        && !recording_only
        && snapshot.is_none()
        && exact_command_response.is_none()
        && answered
            .get("result")
            .and_then(|result| result.get("decision"))
            .and_then(serde_json::Value::as_str)
            == Some("allow");
    // The daemon's custom block replaces the edge response before it routes
    // a sandbox requirement, so a block also drops any routed snapshot.
    if let Some(blocked) = local_cli::custom_rule_response(&answered, &rule_check)
        .map_err(|()| HookDirectDefer::LocalCliRules)?
    {
        answered["harness_response"] = blocked;
        snapshot = None;
        #[cfg(unix)]
        {
            host_receipt = None;
            file_tool_write_allowed = false;
        }
    }
    // A built-in file tool the hook lets through writes in the harness's own
    // process, so the box's journal never sees it: keep the paths' prior
    // state first (GSR-T061). The journal is a net, never a reason to allow.
    #[cfg(unix)]
    if file_tool_write_allowed {
        crate::native_write_journal::keep(
            Path::new(&guard_home),
            Path::new(&workspace),
            &evidence_payload,
            started + Duration::from_millis(deadline_budget_ms),
        );
    }
    // The daemon observed the command line when it drained this record.
    let observation = if pre_tool {
        crate::local_cli_observer::direct_candidate(
            &evidence_payload,
            &workspace,
            &request_home,
            &guard_home,
            launch_env.map(|daemon| crate::local_cli_observer::LaunchEnvironment {
                user_home: daemon.user_home.to_owned(),
                env: daemon.env.clone(),
            }),
        )
    } else {
        None
    };
    let mut evidence = json!({
        "event": event,
        "harness": request.harness,
        "workspace": workspace, "home_dir": request_home,
        "payload": Value::Object(evidence_payload),
        "receipt": answered.get("receipt").cloned().unwrap_or(Value::Null),
        "harness_response": answered["harness_response"].clone(),
    });
    if let Some(notice) = connector_notice {
        evidence[CONNECTOR_NOTICE_FIELD] = notice;
    }
    let evidence = fence::with_wait(evidence, fence_wait);
    // Run live settings checks for any staged PreToolUse handoff inside the
    // direct deadline without popping the note; if deadline or evidence offer
    // fails, the note stays preserved for daemon fallback.
    let handoff_generation = (event
        == crate::context_assistance_prompt::handoff_event(&request.harness))
    .then(|| {
        handoff_payload.as_ref().and_then(|payload| {
            crate::context_assistance_prompt::prepare_pretool_handoff(
                &answered["harness_response"],
                payload,
                &request.harness,
                policy_store,
                Some(workspace.as_str()),
                recording_only,
            )
        })
    })
    .flatten();
    // The bridge has stopped waiting and asked the daemon, which counts and
    // records this call itself. Kept here, the call would be counted twice.
    if caller_waits_for_budget
        && defer::settled_too_late(started, deadline_budget_ms, Instant::now())
    {
        return Err(HookDirectDefer::DeadlineMissed);
    }
    saved_decision::consume::spend_and_offer(
        policy_store.direct_evidence(),
        Path::new(&guard_home),
        evidence,
        binding.resident_activity == Some(true),
        caller_waits_for_budget.then(|| defer::answer_by(started, deadline_budget_ms)),
    )?;
    if let Some(snapshot) = snapshot {
        snapshot.keep();
    }
    // The shell shim, where installed, runs on the host only what this
    // allow names (ADR 0028).
    #[cfg(unix)]
    if let Some(call) = host_receipt {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let _ = crate::shell_receipt::issue_for_shim(
            Path::new(&guard_home),
            &request.harness,
            &call,
            now,
        );
    }
    crate::local_cli_observer::offer(observation);
    if let Some(generation) = handoff_generation {
        if let (Some(reply), Some(payload)) = (
            answered.get_mut("harness_response"),
            handoff_payload.as_ref(),
        ) {
            crate::context_assistance_prompt::commit_pretool_handoff(
                reply,
                payload,
                &request.harness,
                policy_store,
                Some(workspace.as_str()),
                recording_only,
                generation,
            );
        }
    }
    if let Some(transition) = answered
        .as_object_mut()
        .and_then(|answer| answer.remove("transition_hook_observation"))
    {
        if let Some(reply) = answered.get_mut("harness_response") {
            crate::transition_hook_observation::attach(reply, Some(&transition));
        }
        answered["transition_hook_observation"] = transition;
    }
    Ok(answered)
}

#[path = "hook_direct_claude_permission_text.rs"]
pub(crate) mod claude_permission_text;
#[path = "hook_direct_claude_prompt_text.rs"]
pub(crate) mod claude_prompt_text;
#[path = "hook_direct_contained.rs"]
pub(crate) mod contained;
#[path = "hook_direct_cursor.rs"]
pub(crate) mod cursor;
#[path = "hook_direct_cursor_route.rs"]
pub(crate) mod cursor_route;
#[path = "hook_direct_defer.rs"]
mod defer;
pub(crate) use defer::HookDirectDefer;
#[path = "hook_direct_edge.rs"]
mod edge;
#[path = "hook_direct_emergency_safe.rs"]
mod emergency_safe;
#[path = "hook_direct_fence.rs"]
mod fence;
#[path = "hook_direct_lifecycle.rs"]
pub(crate) mod lifecycle;
#[path = "hook_direct_local_cli.rs"]
pub(crate) mod local_cli;
#[path = "hook_direct_names.rs"]
mod names;
#[path = "hook_direct_pi.rs"]
pub(crate) mod pi;
#[path = "hook_direct_saved_decision.rs"]
pub(crate) mod saved_decision;
#[path = "hook_direct_workspace.rs"]
pub(crate) mod workspace;

#[cfg(all(test, unix))]
#[path = "hook_direct_tests.rs"]
mod tests;
