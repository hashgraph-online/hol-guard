//! Deliver requests to a discovered resident, preserving mixed-version peer behavior.
#![forbid(unsafe_code)]

#[cfg(any(unix, windows))]
use std::borrow::Cow;
use std::path::Path;
use std::time::Instant;

use serde_json::Value;

use super::super::handoff_record::Retirement;
use super::super::EVIDENCE_SUBMISSION_UNCERTAIN;
use super::super::{containment, handoff, handoff_record, lease};
use super::{evidence_route, fallback, needs_same_live_runtime, swarm_lookup};
use crate::resident_diagnostics::{note, observe, Phase};
use crate::resident_state::{
    discover_home_states_prefer, runtime_digest, token_from_state,
    validate_package_process_identity, validate_runtime_process_identity,
};

fn write_delivery_uncertain(
    payload: &[u8],
    error: &crate::resident_client::ResidentClientError,
) -> bool {
    error.request_may_have_arrived
        && crate::strict_json_value(payload).is_ok_and(|envelope| {
            match envelope["operation"].as_str() {
                Some("guard_store") => match envelope["request"]["method"].as_str() {
                    Some(
                        "prepare_codex_live_decision"
                        | "verify_workspace_fix_proposals"
                        | "record_headless_receipt"
                        | "record_consumer_artifact_persistence",
                    ) => true,
                    Some("add_receipt") => {
                        envelope["request"]["args"]["receipt"]["approval_source"].as_str()
                            == Some("guard-cloud-headless")
                    }
                    _ => false,
                },
                Some("runner_authority") => matches!(
                    envelope["request"]["kind"].as_str(),
                    Some("continuation_store_begin" | "continuation_store_finalize")
                ),
                _ => false,
            }
        })
}

fn watch_connect_retry(
    payload: &[u8],
    error: &crate::resident_client::ResidentClientError,
    live: impl FnOnce() -> bool,
) -> bool {
    error.code == "native_client_connect_failed"
        && crate::strict_json_value(payload)
            .is_ok_and(|request| super::context_tool_watch(&request))
        && live()
}

fn has_legacy_writer_wire(request: &Value) -> bool {
    // These submissions serialize identically on the previous writer. A
    // combined post-tool request would otherwise be partially interpreted by
    // the old writer before it returned a mismatching request digest.
    match request["action"].as_str() {
        Some("submit_hook_edge_evidence" | "submit_native_decision_receipt") => true,
        Some("submit_post_tool_activity") => {
            request.get("receipt").is_none()
                && request["harness"].is_string()
                && matches!(
                    request["event"].as_str(),
                    Some("PostToolUse" | "PostToolUseFailure")
                )
                && request["payload"].is_object()
        }
        _ => false,
    }
}

/// What asking one discovered resident came to.
enum StateOutcome {
    Answered(Vec<u8>),
    /// This resident cannot answer; try the next one.
    Next,
    /// The deadline passed before it was asked.
    Expired,
}

pub(super) fn try_home_states(
    state_base: &Path,
    payload: &[u8],
    deadline: Instant,
    preferred_digest: &str,
    client_lease: &lease::ClientLease,
    existing_only: bool,
) -> Result<Option<Vec<u8>>, String> {
    let runtime_digest = runtime_digest()?;
    // A long-lived client asks the resident that answered it last before
    // listing the home again. Discovery re-reads and re-checks every state
    // file, which costs far more than the request on a loaded host, and a
    // stream sends several requests per hook. The warm resident gets the same
    // process, endpoint and token checks as a discovered one; a resident that
    // retired its state file, or fails any check, sends this request back
    // through discovery.
    if let Some(warm) = client_lease.take_warm() {
        if warm.state.runtime_sha256 == runtime_digest
            && crate::resident_state::state_file_present(&warm.scope, warm.state.generation)
        {
            match try_state(
                state_base,
                payload,
                deadline,
                &runtime_digest,
                &warm.scope,
                &warm.state,
                existing_only,
            )? {
                StateOutcome::Answered(reply) => {
                    note("client_state_warm", 1);
                    client_lease.keep_warm(warm);
                    return Ok(Some(reply));
                }
                StateOutcome::Expired => return Ok(None),
                StateOutcome::Next => note("client_state_warm_missed", 1),
            }
        }
    }
    let states = discover_home_states_prefer(state_base, Some(preferred_digest))?;
    note("client_states", states.len());
    for (scope, _digest, state) in states {
        match try_state(
            state_base,
            payload,
            deadline,
            &runtime_digest,
            &scope,
            &state,
            existing_only,
        )? {
            StateOutcome::Answered(reply) => {
                if state.runtime_sha256 == runtime_digest {
                    client_lease.keep_warm(lease::WarmResident { scope, state });
                }
                return Ok(Some(reply));
            }
            StateOutcome::Expired => return Ok(None),
            StateOutcome::Next => {}
        }
    }
    Ok(None)
}

fn try_state(
    state_base: &Path,
    payload: &[u8],
    deadline: Instant,
    runtime_digest: &str,
    scope: &Path,
    state: &crate::resident_state::ResidentState,
    existing_only: bool,
) -> Result<StateOutcome, String> {
    if deadline.saturating_duration_since(Instant::now()).is_zero() {
        return Ok(StateOutcome::Expired);
    }
    let same_runtime = runtime_digest == state.runtime_sha256;
    let mut foreign_request = (!same_runtime)
        .then(|| crate::strict_json_value(payload).ok())
        .flatten();
    if foreign_request.as_ref().is_some_and(|request| {
        needs_same_live_runtime(request)
            || (existing_only
                && request["operation"] == "hook_evidence_writer"
                && !has_legacy_writer_wire(&request["request"]))
    }) {
        // These operations require this runtime and must leave other peers running.
        return Ok(StateOutcome::Next);
    }
    // An authenticated older resident may own the snapshot or launch.
    // Query it without retiring it, even if it rejects the lookup.
    let foreign_lookup = foreign_request.as_ref().is_some_and(swarm_lookup);
    let foreign_watch = foreign_request
        .as_ref()
        .is_some_and(super::context_tool_watch);
    let preserve_owner = existing_only || foreign_lookup || foreign_watch;
    // Hand the home over from an older resident nothing of its runtime
    // still uses; this client then starts its own resident.
    if !preserve_owner
        && handoff::retire_orphaned_foreign_resident(
            state_base,
            scope,
            state,
            runtime_digest,
            deadline,
        )
    {
        note("client_state_foreign_retired", 1);
        handoff_record::record(
            state_base,
            runtime_digest,
            &state.runtime_sha256,
            Retirement::Orphaned,
        );
        return Ok(StateOutcome::Next);
    }
    if observe(Phase::ClientIdentity, || {
        if same_runtime {
            validate_package_process_identity(state.process_id, &state.process_start_marker)
        } else {
            validate_runtime_process_identity(
                state.process_id,
                &state.process_start_marker,
                &state.runtime_sha256,
            )
        }
    })
    .is_err()
    {
        return Ok(StateOutcome::Next);
    }
    let token = token_from_state(state)?;
    let identity = crate::resident_client::ExpectedProcessIdentity {
        process_id: state.process_id,
        start_marker: &state.process_start_marker,
        runtime: if same_runtime {
            crate::resident_client::ExpectedRuntime::Package
        } else {
            crate::resident_client::ExpectedRuntime::Digest(&state.runtime_sha256)
        },
    };
    // The launcher advertised its own capability. A live peer owned by an
    // older launcher still needs the established request schema.
    let foreign_hook = foreign_request
        .as_mut()
        .map(crate::resident_hook_edge_envelope::for_foreign_peer)
        .transpose()?
        .flatten();
    let payload = foreign_hook.as_deref().unwrap_or(payload);
    if !same_runtime && handoff::requires_own_runtime(payload) {
        if existing_only || foreign_watch {
            return Ok(StateOutcome::Next);
        }
        // Never let another runtime's resident judge this request: ask it
        // to make way so this client starts a resident of its own.
        if handoff::retire_foreign_resident_for_request(
            scope,
            state,
            runtime_digest,
            payload,
            deadline,
        ) {
            note("client_state_foreign_retired_for_request", 1);
            handoff_record::record(
                state_base,
                runtime_digest,
                &state.runtime_sha256,
                Retirement::Rejected,
            );
            return Ok(StateOutcome::Next);
        }
        // The foreign resident would not make way for a request only this
        // runtime may answer, because its own clients still use it.
        return Err(format!(
            "native_resident_live_request_failed:{}",
            handoff::SHUTDOWN_REFUSED_IN_USE
        ));
    }
    #[cfg(any(unix, windows))]
    let compatible_payload = if same_runtime {
        Cow::Borrowed(payload)
    } else {
        foreign_publication_payload(payload)?
    };
    #[cfg(any(unix, windows))]
    let payload = compatible_payload.as_ref();
    let submission = evidence_route::Submission::prepare(payload)?;
    let payload = submission
        .as_ref()
        .map_or(payload, |submission| submission.payload.as_slice());
    let timeout = deadline.saturating_duration_since(Instant::now());
    if timeout.is_zero() {
        return Ok(StateOutcome::Expired);
    }
    let reply = crate::resident_client::send_request_for_digest_detailed(
        &state.transport,
        &state.endpoint,
        &token,
        payload,
        timeout,
        &identity,
    );
    if let Some(submission) = &submission {
        match reply {
            Ok(reply) => return submission.bind_reply(&reply).map(StateOutcome::Answered),
            Err(ref error) if !containment::is_retryable_live_request_error(error) => {
                // A missing reply cannot prove that the evidence or ACK was
                // not applied. Stop before rediscovery or restart.
                return Err(EVIDENCE_SUBMISSION_UNCERTAIN.to_owned());
            }
            Err(_) => {}
        }
    }
    if reply
        .as_ref()
        .err()
        .is_some_and(|error| !containment::is_retryable_live_request_error(error))
        && evidence_route::may_record_post_tool(payload)
    {
        return Err(EVIDENCE_SUBMISSION_UNCERTAIN.to_owned());
    }
    match reply {
        Ok(reply) if fallback::bound_store_peer_response_invalid(payload, &reply) => {
            // A peer-supplied marker or malformed frame is not evidence of
            // no write. End delivery without fallback or rediscovery.
            return Ok(StateOutcome::Answered(
                crate::resident_protocol::invalid_request_response(false),
            ));
        }
        Ok(reply) if preserve_owner => return Ok(StateOutcome::Answered(reply)),
        // A foreign resident that rejects this runtime's policy snapshot or
        // a request it predates never will admit it; replace it with a
        // resident of our runtime.
        Ok(response)
            if handoff::retire_foreign_resident_rejecting_request(
                scope,
                state,
                runtime_digest,
                &response,
                deadline,
            ) =>
        {
            note("client_state_foreign_rejected", 1);
            handoff_record::record(
                state_base,
                runtime_digest,
                &state.runtime_sha256,
                Retirement::Rejected,
            );
        }
        Ok(reply) if same_runtime => return Ok(StateOutcome::Answered(reply)),
        Ok(reply) => {
            return Ok(StateOutcome::Answered(fallback::reply(
                payload, reply, deadline,
            )))
        }
        Err(error)
            if (existing_only && error.request_may_have_arrived)
                || write_delivery_uncertain(payload, &error) =>
        {
            // The resident may have applied the operation before losing its reply.
            return Err(EVIDENCE_SUBMISSION_UNCERTAIN.to_owned());
        }
        // A passive watch must not report a confirmed empty roster on a
        // transient connection failure to an authenticated, still-live peer.
        // This is a presentation retry, never permission to use a tool.
        Err(error) if watch_connect_retry(payload, &error, || super::state_may_be_live(state)) => {
            return Err(
                "native_resident_live_request_failed:native_client_connect_failed".to_owned(),
            );
        }
        Err(error) if containment::skip_failed_home_state_request(&error, same_runtime, state) => {
            note("client_state_request_skipped", 1);
        }
        Err(error) => {
            let code = if error.code.len() <= 96
                && !error.code.is_empty()
                && error
                    .code
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
            {
                error.code.as_str()
            } else {
                "native_client_request_failed"
            };
            return Err(format!("native_resident_live_request_failed:{code}"));
        }
    }
    Ok(StateOutcome::Next)
}

/// A runtime advertising readiness can still be talking to a foreign live
/// resident. Send that peer only the legacy binding fields it understands.
#[cfg(any(unix, windows))]
pub(super) fn foreign_publication_payload(payload: &[u8]) -> Result<Cow<'_, [u8]>, String> {
    let Ok(mut envelope) = crate::strict_json_value(payload) else {
        return Ok(Cow::Borrowed(payload));
    };
    if envelope["operation"] != "policy_snapshot_push" {
        return Ok(Cow::Borrowed(payload));
    }
    let Some(binding) = envelope
        .get_mut("request")
        .and_then(|request| request.get_mut("direct_lane"))
        .and_then(serde_json::Value::as_object_mut)
    else {
        return Ok(Cow::Borrowed(payload));
    };
    #[cfg(unix)]
    let changed = {
        let readiness = binding.remove("workspace_readiness_lease");
        let consumer = binding.remove("evidence_consumer");
        readiness.is_some() || consumer.is_some()
    };
    #[cfg(windows)]
    let changed = binding
        .remove("windows_workspace_readiness_lease")
        .is_some();
    if !changed {
        return Ok(Cow::Borrowed(payload));
    }
    serde_json::to_vec(&envelope)
        .map(Cow::Owned)
        .map_err(|_| "native_client_frame_invalid".to_owned())
}

#[cfg(test)]
mod legacy_writer_tests {
    use super::has_legacy_writer_wire;
    use serde_json::json;

    #[test]
    fn previous_writer_only_receives_the_shared_submission_shapes() {
        let mut post = json!({
            "action": "submit_post_tool_activity",
            "harness": "codex",
            "event": "PostToolUse",
            "payload": {},
        });
        assert!(has_legacy_writer_wire(&post));
        post["event"] = json!("PostToolUseFailure");
        assert!(has_legacy_writer_wire(&post));
        post["receipt"] = json!({});
        assert!(!has_legacy_writer_wire(&post));
        post["receipt"] = json!(null);
        assert!(!has_legacy_writer_wire(&post));
        post["action"] = json!("submit_remaining_post_tool_activity");
        assert!(!has_legacy_writer_wire(&post));
        for action in [
            "submit_hook_edge_evidence",
            "submit_native_decision_receipt",
        ] {
            assert!(has_legacy_writer_wire(&json!({"action": action})));
        }
    }
}

#[cfg(test)]
mod watch_delivery_tests {
    use super::watch_connect_retry;
    use crate::resident_client::ResidentClientError;

    #[test]
    fn only_a_live_context_watch_connect_failure_keeps_the_roster_for_retry() {
        let watch =
            br#"{"operation":"context_agent","request":{"query":{"input":{"action":"watch"}}}}"#;
        let status =
            br#"{"operation":"context_agent","request":{"query":{"input":{"action":"status"}}}}"#;
        let other =
            br#"{"operation":"guard_store","request":{"query":{"input":{"action":"watch"}}}}"#;
        let connect = ResidentClientError::from("native_client_connect_failed".to_owned());
        let denied = ResidentClientError::from("native_client_identity_mismatch".to_owned());
        assert!(watch_connect_retry(watch, &connect, || true));
        assert!(!watch_connect_retry(watch, &connect, || false));
        assert!(!watch_connect_retry(watch, &denied, || panic!(
            "not a connect failure"
        )));
        for payload in [status.as_slice(), other.as_slice(), b"invalid"] {
            assert!(!watch_connect_retry(payload, &connect, || panic!(
                "not a watch"
            )));
        }
    }
}

#[cfg(test)]
#[path = "managed_resident_workspace_fix_delivery_tests.rs"]
mod workspace_fix_write_delivery_tests;
