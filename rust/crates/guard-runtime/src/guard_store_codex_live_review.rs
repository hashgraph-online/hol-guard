//! Validate the waiting hook worker's verdict in the completion call.

const MAX_FRESH_REVIEW_BYTES: usize = 240 * 1024;

pub(super) fn authorizes(input: Option<&str>) -> bool {
    let Some(input) = input.filter(|input| input.len() <= MAX_FRESH_REVIEW_BYTES) else {
        return false;
    };
    let Ok(response) = crate::strict_json::parse(input.as_bytes()) else {
        return false;
    };
    // The separate verdict call bound its reply to the request digest.
    // Keep refusing data that changes when the resident decodes it.
    let mut canonical = Vec::new();
    guard_contracts::write_canonical_json(&response, &mut canonical).is_ok()
        && canonical == input.as_bytes()
        && crate::hook_artifact_compose_codex_live_allow::fresh_allow_authorized(&response)
}
