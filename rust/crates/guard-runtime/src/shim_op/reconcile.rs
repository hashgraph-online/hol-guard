//! Refresh enrolled package shims and return the evidence from each step.

use guard_command::shims::{self, ShimContext};
use serde_json::{json, Value};

pub(super) fn existing_package_shims(context: &ShimContext) -> Value {
    // The daemon does not source interactive profiles. Dashboard status accounts
    // for persisted shell activation when only the process PATH needs a restart.
    let Ok(initial) = shims::package_shim_dashboard_status(context) else {
        return json!({"failed": true});
    };
    let installed: Vec<String> = initial
        .get("installed_managers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    let mut report = json!({"initial": {
        "manifest_state": initial.get("manifest_state"),
        "installed_managers": installed,
    }});
    if installed.is_empty() {
        return report;
    }
    let Ok(repair) = shims::repair_package_shims(context, Some(&installed), None) else {
        report["failed"] = Value::Bool(true);
        return report;
    };
    report["repaired"] = repair.get("repaired").cloned().unwrap_or_else(|| json!([]));
    let Ok(verified) = shims::package_shim_dashboard_status(context) else {
        report["failed"] = Value::Bool(true);
        return report;
    };
    let details = verified
        .get("manager_details")
        .and_then(Value::as_array)
        .map(|details| {
            details
                .iter()
                .filter_map(Value::as_object)
                .map(|detail| {
                    json!({
                        "manager": detail.get("manager"),
                        "integrity": detail.get("integrity"),
                        "path_active": detail.get("path_active"),
                    })
                })
                .collect::<Vec<_>>()
        });
    report["verified"] = json!({"manager_details": details});
    report
}
