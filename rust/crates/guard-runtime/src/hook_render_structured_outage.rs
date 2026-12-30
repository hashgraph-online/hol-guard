use crate::policy_store::PolicySnapshotStore;
use serde_json::{json, Map, Value};
use std::path::Path;

const FAILURE_REASON: &str = "HOL Guard could not complete the native hook decision safely.";
const EXCEPTION: &str = "native_hook_worker_exception";

pub(super) fn cli_plan() -> Result<Value, &'static str> {
    use crate::hook_direct::pi;
    use crate::policy_store::policy_store_direct_lane::DirectLaneDefer;

    // Only retry a known pre-dispatch refusal while the daemon publishes
    // its acknowledgement. Never replay a request after a lost reply.
    let reopening = [
        DirectLaneDefer::Unbound,
        DirectLaneDefer::SnapshotUnavailable,
        DirectLaneDefer::AckMissing,
        DirectLaneDefer::AckMismatch,
        DirectLaneDefer::AckExpired,
    ]
    .map(DirectLaneDefer::code);
    let retry = json!(["reason", reopening, "retry", "stop"]);
    let deferred = json!(["outcome", ["defer"], retry, "stop"]);
    let within_budget = json!(["$within_budget", [true], deferred, "stop"]);

    // Older residents only answer the destination probe. Package both
    // complete replies so a second RPC cannot outlive that observation.
    let mut legacy = Map::new();
    for host in pi::PI_HARNESSES
        .into_iter()
        .chain(pi::PI_ALIASES.map(|(alias, _)| alias))
    {
        let event = "PostToolUse";
        let clear = failure_document(host, event)?;
        let mut restricted = clear.clone();
        restricted.extend(pi::outage_overlay(host, event, None));
        legacy.insert(host.into(), json!([clear, restricted]));
    }
    Ok(json!({
        "failure_render": "cli_worker_failure",
        // A late or incomplete observation cannot clear a destination.
        "legacy_route": ["$current", [true], ["$restricted", [false], 0, 1], 1],
        "legacy": {"PostToolUse": legacy},
        "reason": FAILURE_REASON,
        "exception": EXCEPTION,
        "unavailable": "native_hook_worker_unavailable",
        "delivery_seconds": 1.0,
        "retry_route": ["$uncertain", [false], within_budget, "stop"],
        "retry_seconds": 0.25,
        "emit": crate::hook_cli_emit::transport(),
    }))
}

pub(super) fn workspace(params: &Map<String, Value>) -> Result<Option<&Path>, &'static str> {
    params
        .get("workspace")
        .map(|value| {
            value
                .as_str()
                .map(Path::new)
                .filter(|path| path.is_absolute())
                .ok_or("native_hook_render_invalid")
        })
        .transpose()
}

fn failure_document(harness: &str, event: &str) -> Result<Map<String, Value>, &'static str> {
    guard_command::hook_responses::fail_closed::response(
        harness,
        event,
        FAILURE_REASON,
        EXCEPTION,
        None,
    )
    .map_err(|_| "native_hook_render_invalid")
}

pub(super) fn worker_failure(
    harness: &str,
    params: &Map<String, Value>,
    store: Option<&PolicySnapshotStore>,
) -> Result<Map<String, Value>, &'static str> {
    let event = params
        .get("event_name")
        .and_then(Value::as_str)
        .ok_or("native_hook_render_invalid")?;
    let mut response = failure_document(harness, event)?;
    // Without a binding or a workspace-aware config check, absence of a
    // managed policy alone cannot clear the destination restriction.
    let outage = unavailable_event(harness, event, store, workspace(params)?)
        .unwrap_or_else(|| crate::hook_direct::pi::outage_overlay(harness, event, None));
    response.extend(outage);
    Ok(response)
}

pub(super) fn unavailable_event(
    harness: &str,
    event: &str,
    store: Option<&PolicySnapshotStore>,
    workspace: Option<&Path>,
) -> Option<Map<String, Value>> {
    if let Some(outage) = bound(harness, event, store) {
        return Some(outage);
    }
    let workspace = workspace?;
    let store = store?;
    if !crate::hook_direct::pi::structured_mediation(harness, event) {
        return Some(Map::new());
    }
    let mut projection = render(harness, event, None, Some(store), Some(workspace));
    match projection["response"].take() {
        Value::Object(outage) => Some(outage),
        _ => None,
    }
}

pub(super) fn bound(
    harness: &str,
    event: &str,
    store: Option<&PolicySnapshotStore>,
) -> Option<Map<String, Value>> {
    // Keep managed-policy file reads off the unavailable-event response path.
    let store = store.filter(|store| store.has_direct_lane_binding())?;
    let view = store.structured_output_config();
    Some(crate::hook_direct::pi::outage_overlay_with_binding(
        harness,
        event,
        view.as_ref(),
        true,
    ))
}

pub(super) fn render(
    harness: &str,
    event: &str,
    explicit_view: Option<Value>,
    store: Option<&PolicySnapshotStore>,
    workspace: Option<&Path>,
) -> Value {
    if explicit_view.is_none() {
        if let Some(outage) = bound(harness, event, store) {
            return json!({"outcome": "document", "response": outage});
        }
    }
    // A direct-lane binding with no view is unresolved and stays fail-closed.
    // Only the native managed-policy loader can positively identify the
    // machine-wide absent-policy case that leaves the destination open.
    let (view, binding_known, native_policy_status) = if explicit_view.is_some() {
        (explicit_view, false, None)
    } else if store.is_some() {
        native_structured_output_binding()
    } else {
        (None, false, None)
    };
    if let (Some("absent"), Some(store)) = (native_policy_status, store) {
        return absent_policy_response(harness, event, store.guard_home(), workspace);
    }
    let overlay = match (native_policy_status, store) {
        (Some(_), _) if !binding_known => {
            crate::hook_direct::pi::outage_overlay_with_binding(harness, event, None, true)
        }
        _ if binding_known => {
            crate::hook_direct::pi::outage_overlay_with_binding(harness, event, view.as_ref(), true)
        }
        _ => crate::hook_direct::pi::outage_overlay(harness, event, view.as_ref()),
    };
    let mut payload = json!({"outcome": "document", "response": overlay});
    if let Some(status) = native_policy_status {
        payload["native_policy_status"] = Value::String(status.to_owned());
    }
    payload
}

fn absent_policy_response(
    harness: &str,
    event: &str,
    guard_home: &Path,
    workspace: Option<&Path>,
) -> Value {
    let (overlay, status) = match workspace {
        Some(workspace) => (
            absent_policy_overlay(harness, event, guard_home, Some(workspace)),
            "absent_config_checked",
        ),
        // Older workers omit workspace and rely on this exact status to
        // perform their own workspace-aware config check before delivery.
        None => (
            crate::hook_direct::pi::outage_overlay_without_managed_policy(harness, event),
            "absent",
        ),
    };
    json!({"outcome": "document", "response": overlay, "native_policy_status": status})
}

fn absent_policy_overlay(
    harness: &str,
    event: &str,
    guard_home: &Path,
    workspace: Option<&Path>,
) -> Map<String, Value> {
    use crate::hook_direct::pi;

    if pi::structured_mediation(harness, event)
        && crate::guard_config_load::load_under(guard_home, workspace, None).is_err()
    {
        return pi::outage_overlay(harness, event, None);
    }
    pi::outage_overlay_without_managed_policy(harness, event)
}

fn native_structured_output_binding() -> (Option<Value>, bool, Option<&'static str>) {
    let state = crate::managed_policy_load::load_managed_policy(
        &crate::managed_policy_load::ManagedPolicySource::native(),
    );
    if state.status == crate::managed_policy_load::ManagedPolicyStatus::Absent {
        return (None, true, Some("absent"));
    }
    let Some(policy) = state.policy else {
        return (None, false, Some(state.status.as_str()));
    };
    let policy_hash = policy.content_hash.clone();
    let locked_settings = policy.locked_settings.iter().cloned().collect::<Vec<_>>();
    let settings = policy
        .settings
        .get("data_control")
        .and_then(Value::as_object)
        .and_then(|control| control.get("structured_output"))
        .map(|structured| json!({"data_control": {"structured_output": structured}}))
        .unwrap_or_else(|| json!({}));
    (
        Some(json!({
            "managed_policy_status": state.status.as_str(),
            "managed_policy_hash": policy_hash,
            "managed_locked_settings": locked_settings,
            "managed_policy": {
                "content_hash": policy.content_hash,
                "settings": settings,
            },
        })),
        true,
        Some("active"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package_authority_config::{HOME_CONFIG_FILENAME, WORKSPACE_CONFIG_FILENAMES};

    #[test]
    fn absent_policy_requires_workspace_before_stamping_checked() {
        let home = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let legacy = absent_policy_response("omp", "PostToolUse", home.path(), None);
        assert_eq!(legacy["native_policy_status"], "absent");
        assert_eq!(legacy["response"], json!({}));

        let checked =
            absent_policy_response("omp", "PostToolUse", home.path(), Some(workspace.path()));
        assert_eq!(checked["native_policy_status"], "absent_config_checked");
        assert_eq!(checked["response"], json!({}));
    }

    #[test]
    fn absent_policy_only_leaves_destination_open_with_readable_config() {
        let home = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let overlay =
            || absent_policy_overlay("omp", "PostToolUse", home.path(), Some(workspace.path()));

        assert!(overlay().is_empty());

        let project_file = workspace.path().join(WORKSPACE_CONFIG_FILENAMES[1]);
        std::fs::write(&project_file, "[broken").unwrap();
        assert_eq!(
            overlay()["structured_content_mediation"]["action"],
            "withhold"
        );

        std::fs::remove_file(project_file).unwrap();
        std::fs::write(home.path().join(HOME_CONFIG_FILENAME), "[broken").unwrap();
        assert_eq!(
            overlay()["structured_content_mediation"]["action"],
            "withhold"
        );
    }
}
