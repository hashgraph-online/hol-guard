use crate::policy_store::PolicySnapshotStore;
use serde_json::{json, Map, Value};
use std::path::Path;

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
    let overlay = match (native_policy_status, store) {
        (Some("absent"), Some(store)) => {
            absent_policy_overlay(harness, event, store.guard_home(), workspace)
        }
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
        // Legacy clients interpret "absent" as a request to read config again.
        let status = if status == "absent" {
            "absent_config_checked"
        } else {
            status
        };
        payload["native_policy_status"] = Value::String(status.to_owned());
    }
    payload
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
