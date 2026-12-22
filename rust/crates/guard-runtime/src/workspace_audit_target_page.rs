//! Separate audit intent boundaries from bounded inventory transport pages.

use super::{invalid, json, SupplyChainEvalResultV1, Value, INVENTORY_PAGE_BYTES};

/// The existing audit artifact budget counts compact CPython ASCII JSON for
/// each complete target, without an extra comma between those measured rows.
pub(super) const AUDIT_TARGET_PAGE_BYTES: usize = 512 * 1024;
// Allow multiple intents when metadata is small. The complete envelope is
// measured separately; adding more targets must not crowd out metadata.
pub(super) const AUDIT_TARGET_TRANSPORT_BYTES: usize = INVENTORY_PAGE_BYTES + 64 * 1024;
pub(super) const TARGET_EXCEEDS_AUDIT_BOUND: &str =
    "workspace_inventory_target_exceeds_request_bound";

#[derive(Debug, PartialEq)]
pub(super) struct AuditTargetPage {
    pub(super) targets: Vec<Value>,
    pub(super) chunk_ends: Vec<usize>,
    pub(super) next_offset: Option<usize>,
}

/// Plan complete audit intents and pack several in one inventory transport
/// page. The next request resumes at a native intent boundary, never partway
/// through one, so chunk ordering is independent of the transport limit.
pub(super) fn audit_target_values(
    items: &[Value],
    offset: usize,
    intent_limit: usize,
    page_limit: usize,
    project: impl Fn(&Value) -> Result<Value, String>,
) -> Result<AuditTargetPage, String> {
    if offset > items.len() || (offset == items.len() && offset != 0) {
        return Err(invalid());
    }
    let mut encoded = Vec::new();
    let mut targets = Vec::new();
    let mut chunk_ends = Vec::new();
    let mut pending = Vec::new();
    let mut committed_bytes = 0;
    let mut pending_bytes = 0;
    let mut intent_bytes = 0;
    for item in items.iter().skip(offset) {
        let target = project(item)?;
        encoded.clear();
        guard_contracts::write_canonical_json_with_limit(
            &target,
            &mut encoded,
            intent_limit,
            TARGET_EXCEEDS_AUDIT_BOUND,
        )?;
        let target_bytes = serde_json::to_vec(&target).map_err(|_| invalid())?.len() + 1;
        if !pending.is_empty() && intent_bytes + encoded.len() > intent_limit {
            targets.append(&mut pending);
            chunk_ends.push(targets.len());
            committed_bytes += pending_bytes;
            pending_bytes = 0;
            intent_bytes = 0;
        }
        if !targets.is_empty() && committed_bytes + pending_bytes + target_bytes > page_limit {
            pending.clear();
            break;
        }
        pending_bytes += target_bytes;
        intent_bytes += encoded.len();
        pending.push(target);
    }
    if !pending.is_empty() {
        targets.append(&mut pending);
        chunk_ends.push(targets.len());
    }
    let end = offset + targets.len();
    Ok(AuditTargetPage {
        targets,
        chunk_ends,
        next_offset: (end < items.len()).then_some(end),
    })
}

/// Check the complete reply, including metadata and authentication fields.
/// When metadata is large, retry encoding with fewer *complete* intents
/// using the same snapshot; never rebuild it or move an intent boundary.
pub(super) fn encode_audit_target_page(
    mut response: SupplyChainEvalResultV1,
    start_offset: usize,
) -> Result<Vec<u8>, String> {
    loop {
        match crate::encode_response(&response) {
            Err(error) if error == "native_response_too_large" => {
                let Some(payload) = response.payload.as_mut() else {
                    return Err(error);
                };
                let Some(ends) = payload
                    .get_mut("audit_chunk_ends")
                    .and_then(Value::as_array_mut)
                else {
                    return Err(error);
                };
                if ends.len() <= 1 {
                    return Err(error);
                }
                ends.pop();
                let end = ends
                    .last()
                    .and_then(Value::as_u64)
                    .and_then(|value| usize::try_from(value).ok())
                    .ok_or_else(invalid)?;
                let targets = payload["scan_targets"].as_array_mut().ok_or_else(invalid)?;
                targets.truncate(end);
                payload["next_offset"] = json!(start_offset + end);
            }
            result => return result,
        }
    }
}
