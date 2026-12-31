#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::path::Path;

use crate::resident_diagnostics::{observe, Phase};

const FRAME_HEADER_BYTES: usize = 4;

pub(crate) fn route(args: &[String]) -> Option<Result<(), String>> {
    match args {
        [command, flag, state_dir] if command == "resident-client-stream" && flag == "--stdin" => {
            Some(run(Path::new(state_dir)))
        }
        [command, flag, state_dir, expected_flag, expected]
            if command == "resident-client-stream"
                && flag == "--stdin"
                && expected_flag == "--expected-runtime-sha256" =>
        {
            // Bind before taking a client lease or reading a request frame.
            Some((|| {
                if crate::resident_state::runtime_digest()? != *expected {
                    return Err("native_resident_runtime_identity_mismatch".to_owned());
                }
                run(Path::new(state_dir))
            })())
        }
        _ => None,
    }
}

pub(super) fn read_frame(input: &mut impl Read) -> Result<Option<Vec<u8>>, String> {
    let mut header = [0u8; FRAME_HEADER_BYTES];
    match input.read(&mut header[..1]) {
        Ok(0) => return Ok(None),
        Ok(_) => {}
        Err(_) => return Ok(None),
    }
    input
        .read_exact(&mut header[1..])
        .map_err(|_| "native_client_stream_frame_truncated".to_owned())?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > crate::MAX_NATIVE_REQUEST_BYTES {
        return Err("native_client_stream_request_too_large".to_owned());
    }
    let mut payload = vec![0u8; length];
    input
        .read_exact(&mut payload)
        .map_err(|_| "native_client_stream_frame_truncated".to_owned())?;
    Ok(Some(payload))
}

pub(super) fn write_frame(output: &mut impl Write, response: &[u8]) -> Result<(), String> {
    if response.is_empty() || response.len() > crate::MAX_NATIVE_RESPONSE_BYTES {
        return Err("native_client_stream_response_too_large".to_owned());
    }
    output
        .write_all(&(response.len() as u32).to_be_bytes())
        .and_then(|()| output.write_all(response))
        .and_then(|()| output.flush())
        .map_err(|_| "native_client_stream_write_failed".to_owned())
}

/// Only the method-specific uncertain delivery raised by the local managed
/// client is exposed to the framed caller. A missing lease is not an
/// attempted delivery either.
fn verification_write(payload: &[u8]) -> bool {
    use guard_contracts::{GuardStoreRequestV1, GUARD_STORE_REQUEST_SCHEMA};
    use serde_json::Value;

    let Ok(mut envelope) = crate::strict_json_value(payload) else {
        return false;
    };
    let Some(fields) = envelope.as_object_mut() else {
        return false;
    };
    if fields.get("operation").and_then(Value::as_str) != Some("guard_store")
        || fields
            .keys()
            .any(|key| !matches!(key.as_str(), "operation" | "request" | "deadline_budget_ms"))
        || fields
            .get("deadline_budget_ms")
            .is_some_and(|budget| budget.as_u64().is_none_or(|ms| ms == 0))
    {
        return false;
    }
    let Some(request) = fields.remove("request") else {
        return false;
    };
    let Ok(request) = crate::strict_json::from_value::<GuardStoreRequestV1>(request) else {
        return false;
    };
    request.schema == GUARD_STORE_REQUEST_SCHEMA
        && request.method == "verify_workspace_fix_proposals"
        && !request.request_id.is_empty()
        && !request.source.is_empty()
        && !request.store_path.is_empty()
        && !request.guard_home.is_empty()
        && (1..=crate::guard_store_op::MAX_BUSY_TIMEOUT_MS).contains(&request.busy_timeout_ms)
        && request.args.len() == 3
        && request
            .args
            .get("codebase_key")
            .is_some_and(Value::is_string)
        && request
            .args
            .get("worktree_key")
            .is_some_and(Value::is_string)
        && request.args.get("now_ms").is_some_and(Value::is_i64)
}

/// The host recognizes only this tiny schema-less frame. A reply from a
/// peer is not proof that the local sender lost a write's response. Suppress
/// this exact shape only on the verification route, even for a malformed
/// verification request; other peer responses retain their original bytes.
fn peer_verification_marker(payload: &[u8], response: &[u8]) -> bool {
    use serde_json::Value;

    if response.len() > 128 {
        return false;
    }
    let Ok(decoded) = crate::strict_json_value(response) else {
        return false;
    };
    let Some(fields) = decoded.as_object() else {
        return false;
    };
    if fields.len() != 2
        || fields.get("error").and_then(Value::as_str) != Some(super::EVIDENCE_SUBMISSION_UNCERTAIN)
        || fields.get("retryable").and_then(Value::as_bool) != Some(false)
    {
        return false;
    }
    crate::strict_json_value(payload).is_ok_and(|envelope| {
        envelope["operation"].as_str() == Some("guard_store")
            && envelope["request"]["method"].as_str() == Some("verify_workspace_fix_proposals")
    })
}

fn dispatch_response(payload: &[u8], result: Result<Vec<u8>, String>) -> (Vec<u8>, bool) {
    match result {
        Ok(response) if peer_verification_marker(payload, &response) => (
            crate::resident_protocol::invalid_request_response(false),
            false,
        ),
        Ok(response) => (response, false),
        Err(error) => {
            let should_exit = error == "native_resident_update_in_progress"
                || error == "native_resident_runtime_identity_mismatch";
            // write_delivery_uncertain stops rediscovery/replay after the
            // request may have arrived. For this exact method only, keep
            // that local terminal marker so the host can refresh existing
            // rows without repeating the write. Never expose arbitrary errors.
            let response =
                if error == super::EVIDENCE_SUBMISSION_UNCERTAIN && verification_write(payload) {
                    crate::resident_protocol::error_response(
                        super::EVIDENCE_SUBMISSION_UNCERTAIN,
                        false,
                    )
                } else {
                    crate::resident_protocol::safe_error_response(&error, false)
                };
            (response, should_exit)
        }
    }
}

pub(super) fn run(state_base: &Path) -> Result<(), String> {
    // Hold the client lease for the stream lifetime so idle holders keep the
    // resident alive. Still wait for a request before answering, so a lease
    // failure is framed instead of exiting with an empty stdout.
    let client_lease = observe(Phase::StreamLease, || super::lease::acquire(state_base));
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    loop {
        let Some(payload) = read_frame(&mut input)? else {
            return Ok(());
        };
        let timeout = super::client_timeout(&payload);
        let (response, should_exit) = match client_lease.as_ref() {
            Ok(lease) => dispatch_response(
                &payload,
                observe(Phase::StreamDispatch, || {
                    super::client_request_with_lease(state_base, &payload, timeout, lease)
                }),
            ),
            Err(error) => (
                crate::resident_protocol::safe_error_response(error, false),
                false,
            ),
        };
        observe(Phase::StreamResponseWrite, || {
            write_frame(&mut output, &response)
        })?;
        if should_exit {
            return Ok(());
        }
    }
}

#[cfg(test)]
#[path = "managed_resident_client_stream_uncertainty_tests.rs"]
mod uncertainty_tests;
