//! Create or authenticate a captured request with the local key and private file.

use std::path::Path;

use serde_json::{json, Value};

use super::{
    invalid, kind, open_request, refused, review_request, seal_payload, Kind, Request, Secret,
};
use crate::codex_hook_key;
use crate::transition_files::{read_review_artifact, write_review_artifact, Budget, Fault};

fn key(home: &str) -> Result<Secret, &'static str> {
    let held = codex_hook_key::read_matching(home, None, None)?;
    Ok(Secret {
        key: held.key,
        key_id: held.key_id,
        installation_id: held.installation_id,
    })
}

fn key_error(reason: &str) -> Value {
    let (code, message) = crate::codex_hook_manifest_refusal::key_refusal(reason);
    // Preserve the bare reason for callers predating structured artifact failures.
    json!({"key_error": reason, "artifact_error": Fault::Integrity(code, message).to_json()})
}

pub(super) fn answer(request: &Request) -> Result<Value, String> {
    let path = request.path.as_deref().ok_or_else(invalid)?;
    let expected = request.expected_sha256.as_deref().ok_or_else(invalid)?;
    let raw = match read_review_artifact(Path::new(path), expected) {
        Ok(raw) => raw,
        Err(Fault::Transition(reason)) => return Ok(json!({"artifact_error": reason})),
        Err(_) => return Err(invalid()),
    };
    if request.verify_only {
        return Ok(json!({"verified": true}));
    }

    let kind = kind(request)?;
    if !matches!(kind, Kind::RepairRequest | Kind::InverseRequest) {
        return Err(invalid());
    }
    let home = request.guard_home.as_deref().ok_or_else(invalid)?;
    let config = request.config_path.as_deref().ok_or_else(invalid)?;
    let now = request.now_monotonic.ok_or_else(invalid)?;
    let secret = match key(home) {
        Ok(secret) => secret,
        Err(reason) => return Ok(key_error(reason)),
    };
    let Ok(text) = std::str::from_utf8(&raw) else {
        return Ok(refused("undecodable"));
    };
    Ok(match open_request(kind, text, home, config, now, &secret) {
        Ok((payload, signed_at)) => json!({"payload": payload, "signed_at": signed_at}),
        Err(reason) => refused(reason),
    })
}

/// Only a signed artifact can supply the plan. Neither the caller nor the
/// artifact may choose a different installation or grant an operation.
pub(super) fn load_plan(request: &Request) -> Result<Value, String> {
    if request.verify_only {
        return Err(invalid());
    }
    let context = request.payload.as_ref().ok_or_else(invalid)?;
    let opened = answer(request)?;
    let Some(payload) = opened.get("payload") else {
        return Ok(opened);
    };
    let result = crate::transition_files::check_reviewed_plan(
        context,
        request.guard_home.as_deref().ok_or_else(invalid)?,
        request.config_path.as_deref().ok_or_else(invalid)?,
        kind(request)? == Kind::InverseRequest,
        &payload["plan"],
    );
    let mut checked = match result {
        Ok(value) => value,
        Err(fault) => return Ok(json!({"artifact_error": fault.to_json()})),
    };
    if checked["subject"].as_str().is_none()
        || checked["subject"] != payload["subject"]
        || checked["payload"]["operation_id"] != opened["signed_at"]
    {
        return Ok(json!({"artifact_error": "authority_repair_request_plan_invalid"}));
    }
    Ok(json!({"plan": checked["payload"].take(), "change": checked["change"]}))
}

/// Compare the decoded plan against live files and the retained receipt before
/// reopening the artifact. Derive the binding from the compared bytes.
pub(super) fn finalize_repair(request: &Request) -> Result<Value, String> {
    if request.verify_only || kind(request)? != Kind::RepairRequest {
        return Err(invalid());
    }
    let args = request.payload.as_ref().ok_or_else(invalid)?;
    let checked = match crate::transition_files::checked_capture(args)? {
        Ok(value) => value,
        Err(fault) => return Ok(json!({"artifact_error": fault.to_json()})),
    };
    confirm(
        request,
        checked["payload"]["operation_id"]
            .as_str()
            .ok_or_else(invalid)?,
        checked["subject"].as_str().ok_or_else(invalid)?,
        Some(&checked["payload"]),
    )
}

/// Reopen the exact private file with the current installation key after the
/// caller compared the live dependencies. A digest-only receipt is insufficient.
pub(super) fn finalize(request: &Request) -> Result<Value, String> {
    if request.verify_only {
        return Err(invalid());
    }
    let binding = request.payload.as_ref().ok_or_else(invalid)?;
    let operation = binding
        .get("operation_id")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    let subject = binding
        .get("subject")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    confirm(request, operation, subject, None)
}

fn confirm(
    request: &Request,
    operation: &str,
    subject: &str,
    compared: Option<&Value>,
) -> Result<Value, String> {
    let opened = answer(request)?;
    let Some(payload) = opened.get("payload") else {
        return Ok(opened);
    };
    if opened["signed_at"] != operation
        || payload["plan"]["operation_id"] != operation
        || payload["subject"] != subject
        || compared.is_some_and(|plan| plan != &payload["plan"])
    {
        return Ok(json!({"artifact_error": "authority_repair_request_plan_invalid"}));
    }
    // The caller also enforces this authenticated deadline on receipt. The
    // monotonic timestamp sent to open_request predates the file read.
    Ok(json!({"verified": true, "expires_monotonic": payload["expires_monotonic"]}))
}

pub(super) fn create(request: &Request) -> Result<Value, String> {
    let kind = kind(request)?;
    if !matches!(kind, Kind::RepairRequest | Kind::InverseRequest) {
        return Err(invalid());
    }
    let path = Path::new(request.path.as_deref().ok_or_else(invalid)?);
    let home = request.guard_home.as_deref().ok_or_else(invalid)?;
    let millis = request.budget_ms.ok_or_else(invalid)?;
    let budget = Budget::parse(Some(&json!({"inverse_ms": millis}))).map_err(str::to_owned)?;
    if let Err(fault) = budget.inverse() {
        return Ok(json!({"artifact_error": fault.to_json()}));
    }
    let secret = match key(home) {
        Ok(secret) => secret,
        Err(reason) => return Ok(key_error(reason)),
    };
    let payload = review_request::payload(request, kind, &secret)?;
    if request.op == "create_review_plan" {
        if kind != Kind::RepairRequest {
            return Err(invalid());
        }
        let checked = match crate::transition_files::check_reviewed_plan(
            request.review_context.as_ref().ok_or_else(invalid)?,
            home,
            request.config_path.as_deref().ok_or_else(invalid)?,
            false,
            payload.get("plan").ok_or_else(invalid)?,
        ) {
            Ok(value) => value,
            Err(fault) => return Ok(json!({"artifact_error": fault.to_json()})),
        };
        if checked["subject"].as_str().is_none()
            || checked.get("subject") != payload.get("subject")
            || checked.get("payload") != payload.get("plan")
        {
            return Ok(json!({"artifact_error": "authority_repair_request_plan_invalid"}));
        }
        if let Err(fault) = budget.inverse() {
            return Ok(json!({"artifact_error": fault.to_json()}));
        }
    }
    let sealed = seal_payload(request, kind, &secret, payload)?;
    let Some(encoded) = sealed["text"].as_str() else {
        return Ok(sealed);
    };
    let result = match write_review_artifact(path, encoded.as_bytes(), &budget) {
        Ok(digest) => json!({"sha256": digest}),
        Err(fault) => json!({"artifact_error": fault.to_json()}),
    };
    Ok(result)
}
