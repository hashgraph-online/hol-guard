//! The call snapshot the resident hands the sink: read once, checked, removed.

use sha2::{Digest, Sha256};

use crate::hook_direct::contained::request::{
    with_snapshot, MAX_REQUEST_BYTES, REQUEST_DIRECTORY_PREFIX, REQUEST_FILE_NAME,
};

use super::*;

/// Read, check and remove the snapshot the resident wrote: the call it holds.
pub(super) fn read_request(
    path: &Path,
    digest: &str,
    workspace: &Path,
) -> Outcome<Map<String, Value>> {
    let parent = path
        .parent()
        .ok_or_else(|| Failure::unauthorized_at("request_no_parent"))?;
    let parent_named = parent
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with(REQUEST_DIRECTORY_PREFIX));
    let digest_valid = digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if path.file_name().and_then(|name| name.to_str()) != Some(REQUEST_FILE_NAME)
        || !parent_named
        || !digest_valid
    {
        return Err(Failure::unauthorized_at("request_file_shape"));
    }
    let mut site = "request_unreadable";
    with_snapshot(path, true, |raw| {
        if raw.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let payload = decode_request(&raw, digest, workspace);
        if payload.is_none() {
            site = "request_digest_or_workspace";
        }
        payload
    })
    .ok_or_else(|| Failure::unauthorized_at(site))
}

/// The call in a snapshot whose digest is `digest`, written for `workspace`.
pub(super) fn decode_request(
    raw: &[u8],
    digest: &str,
    workspace: &Path,
) -> Option<Map<String, Value>> {
    if hex::encode(Sha256::digest(raw)) != digest {
        return None;
    }
    crate::contained_test_request::checked_payload(crate::strict_json::parse(raw).ok()?, workspace)
}
