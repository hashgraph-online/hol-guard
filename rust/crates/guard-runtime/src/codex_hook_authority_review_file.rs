//! Authenticate a captured request locally, keeping the key and raw file in Rust.

use std::path::Path;

use serde_json::{json, Value};

use super::{invalid, kind, open_request, refused, Kind, Request, Secret};
use crate::codex_hook_key;
use crate::transition_files::{read_review_artifact, Fault};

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
    let held = match codex_hook_key::read_matching(home, None, None) {
        Ok(key) => key,
        Err(reason) => return Ok(json!({"key_error": reason})),
    };
    let secret = Secret {
        key: held.key,
        key_id: held.key_id,
        installation_id: held.installation_id,
    };
    let Ok(text) = std::str::from_utf8(&raw) else {
        return Ok(refused("undecodable"));
    };
    Ok(match open_request(kind, text, home, config, now, &secret) {
        Ok((payload, signed_at)) => json!({"payload": payload, "signed_at": signed_at}),
        Err(reason) => refused(reason),
    })
}
