//! BP-T025: what a confirmed connect wrote, and where.
//!
//! The answer to a confirmed connect lists every file Guard changed: the AI tool's settings
//! file with the one server entry Guard wrote, the copy of the file it kept before writing, and
//! the driver version it recorded in its own store. The entry is the one Guard builds from the
//! driver profile, which names the package, its version and its options and nothing from the
//! person's other entries, so no setting or secret of theirs is repeated. For an entry of the
//! person's own that Guard pins, only its name and the package word are named.

use std::path::Path;

use serde_json::{json, Value};

use crate::browser_driver_connect::{harness_label, Plan};

/// What `plan` changed: `written` when the settings file was written, `recorded` when the
/// driver version was recorded. `lines` are the same facts as text.
pub(crate) fn receipt(plan: &Plan, guard_home: &Path, written: bool, recorded: bool) -> Value {
    let harness = harness_label(plan.harness).unwrap_or(plan.harness);
    let settings = plan.path.display().to_string();
    let server = plan.entry_name();
    let mut changes = Vec::new();
    let mut lines = Vec::new();
    if written {
        let (change, verb) = match plan.server.action {
            "create_file" => ("created", "Created"),
            "repin" => ("repinned", "Repinned"),
            _ => ("added", "Added"),
        };
        changes.push(json!({
            "path": settings,
            "change": change,
            "server_name": server,
            "entry": plan.server.entry,
        }));
        let entry = plan.pinned_entry.as_ref().map_or_else(
            || launch_text(&plan.server.entry),
            crate::browser_driver_connect::Pinned::words,
        );
        lines.push(match change {
            "created" => format!("{verb} {settings} with the {server} server: {entry}"),
            _ => format!("{verb} the {server} server in {settings}: {entry}"),
        });
        if plan.before.is_some() {
            let backups = crate::browser_driver_connect::backups_dir(guard_home, plan.harness);
            let backups = backups.display().to_string();
            changes.push(json!({"path": backups, "change": "backup"}));
            lines.push(format!("Kept the earlier {harness} settings in {backups}"));
        }
    }
    if recorded {
        let version = format!("{}@{}", plan.driver.package(), plan.pin.version);
        changes.push(json!({"change": "recorded", "package": version}));
        lines.push(format!(
            "Recorded {version} in Guard's package records, so {harness} starts it without a review"
        ));
    }
    if lines.is_empty() {
        lines.push("Nothing was written.".to_owned());
    }
    json!({"changes": changes, "lines": lines})
}

/// `npx -y @scope/name@1.2.3 --isolated` for an entry Guard wrote.
fn launch_text(entry: &Value) -> String {
    let command = entry.get("command").and_then(Value::as_str).unwrap_or("");
    let args = entry
        .get("args")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str);
    std::iter::once(command)
        .chain(args)
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
#[path = "browser_driver_connect_receipt_tests.rs"]
mod tests;
