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
