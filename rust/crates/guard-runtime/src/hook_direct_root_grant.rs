//! Root grants on the receipt the workspace sink asks for (GSB-T035).
//!
//! When contained entry is on, the sink asks the resident for the receipt of
//! the call it is about to box. The resident then lists, in that receipt, the
//! folders outside the workspace that the command names and that an allow
//! saved by the approval gate covers (`contained_root_grant`). Each is looked
//! up through the same verified, non-consuming read a site grant uses, under
//! an artifact id bound to the harness, the workspace and the folder. A read
//! that fails, a store the resident does not read as the daemon does, or any
//! other doubt lists nothing, and the box runs as it would have without the
//! grant.

use std::path::Path;

use serde_json::{json, Value};

use super::store::StoreShape;
use super::{lookup, site_grant, Context};
use crate::contained_root_grant::{artifact_hash, artifact_id, candidates, ROOTS_FIELD};
use crate::contained_workspace_sink::{WORKSPACE_PROFILE, WORKSPACE_REASON};
use crate::local_store_read::{open_read_only, STORE_FILE_NAME};

const RECEIPT_ONLY_FIELD: &str = "guard_containment_receipt_only";

/// List the granted folders in `response` when it is the workspace sandbox
/// receipt the sink asked for.
pub(in crate::hook_direct) fn attach(response: &mut Value, context: &Context<'_>) {
    if context.payload.get(RECEIPT_ONLY_FIELD) != Some(&Value::Bool(true))
        || !sandbox_receipt(response)
        || !guard_command::contained_entry::enabled(
            Some(Path::new(context.guard_home)),
            context.harness,
        )
    {
        return;
    }
    let Some(command) = context
        .payload
        .get("tool_input")
        .and_then(|input| input.get("command"))
        .and_then(Value::as_str)
    else {
        return;
    };
    let roots = granted(context, command);
    if let (false, Some(response)) = (roots.is_empty(), response.as_object_mut()) {
        response.insert(ROOTS_FIELD.to_owned(), json!(roots));
    }
}

fn sandbox_receipt(response: &Value) -> bool {
    let text = |name: &str| response.get(name).and_then(Value::as_str);
    text("decision") == Some("deny")
        && text("policy_action") == Some("sandbox-required")
        && text("reason_code") == Some(WORKSPACE_REASON)
        && text("required_execution_profile") == Some(WORKSPACE_PROFILE)
        && response.get("observe_mode") != Some(&Value::Bool(true))
}

/// The folders `command` names that a saved allow covers, in order.
fn granted(context: &Context<'_>, command: &str) -> Vec<String> {
    let named = candidates(
        command,
        Path::new(context.workspace),
        Path::new(context.home_dir),
        Path::new(context.guard_home),
    );
    if named.is_empty() {
        return Vec::new();
    }
    let Some(connection) = open_read_only(&Path::new(context.guard_home).join(STORE_FILE_NAME))
        .ok()
        .flatten()
    else {
        return Vec::new();
    };
    // One read snapshot for every folder, so a decision the daemon commits
    // in between cannot change some answers and not others.
    let Ok(_snapshot) = connection.unchecked_transaction() else {
        return Vec::new();
    };
    let mut roots = Vec::new();
    for root in named {
        let id = artifact_id(context.harness, context.workspace, &root);
        let store = StoreShape {
            connection: &connection,
            harness: context.harness,
            artifact_id: &id,
        };
        if !store.supported().unwrap_or(false) {
            return Vec::new();
        }
        if !store.decided(None).unwrap_or(false) {
            continue;
        }
        // The proposal binds the workspace and the folder in its hash, and
        // the gate saves the allow with it, so the lookup asks for that hash.
        let hash = artifact_hash(context.workspace, &root);
        match lookup::policy_lookup(context, &connection, &id, Some(&hash)) {
            Ok(found) if site_grant::covers(&found, &id) => roots.push(root),
            Ok(_) => {}
            Err(_) => return Vec::new(),
        }
    }
    roots
}

#[cfg(test)]
#[path = "hook_direct_root_grant_tests.rs"]
mod tests;
