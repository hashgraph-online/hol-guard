//! Read-only display of an already finished hook removal or dry run.

use super::{invalid, Request, REINSTALL_COMMAND};
use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) const FEATURE: &str = "native-hook-removal-summary-v1";
pub(crate) const LOCATION_FEATURE: &str = "native-hook-removal-summary-location-v1";

#[derive(Deserialize)]
pub(super) struct Report {
    dry_run: bool,
    status: String,
    harnesses: Vec<Harness>,
    affected_harness_count: Option<usize>,
    removed_hook_count: Option<usize>,
    reason: Option<String>,
    backup_dir: Option<String>,
    possible_backup_dir: Option<String>,
    reinstall_command: Option<String>,
    #[serde(default)]
    outcome_unconfirmed: bool,
}

#[derive(Deserialize)]
struct Harness {
    harness: String,
}

pub(super) fn answer(request: &Request) -> Result<Value, String> {
    if request.path.is_some()
        || !request.candidates.is_empty()
        || !request.roots.is_empty()
        || request.dry_run
    {
        return Err(invalid());
    }
    let report = request.summary.as_ref().ok_or_else(invalid)?;
    let count = report.harnesses.len();
    let names = if count == 0 {
        "none".to_owned()
    } else {
        report
            .harnesses
            .iter()
            .map(|row| row.harness.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    if !report.dry_run && report.status == "partial" && !report.outcome_unconfirmed {
        if let Some(message) = not_started_message(report.reason.as_deref()) {
            return Ok(json!({"summary": message}));
        }
    }
    let summary = match (report.dry_run, report.status.as_str()) {
        (true, _) if count == 0 => "No Guard hooks found. Nothing would be removed.".to_owned(),
        (true, _) => format!("Dry run. Guard hooks would be removed from {count} app(s): {names}."),
        (false, "nothing_to_remove") => "No Guard hooks found. Nothing to remove.".to_owned(),
        (false, "partial") if report.outcome_unconfirmed => {
            let mut lines = vec![format!(
                "Guard could not confirm hook removal for: {names}."
            )];
            if let Some(dir) = [
                report.backup_dir.as_deref(),
                report.possible_backup_dir.as_deref(),
            ]
            .into_iter()
            .flatten()
            .find(|s| !s.is_empty())
            {
                lines.push(format!("Backup copies may exist in: {dir}"));
            }
            lines.push("See `--json` for details.".to_owned());
            lines.join("\n")
        }
        (false, "removed" | "partial") => {
            let affected = report.affected_harness_count.unwrap_or(count);
            let mut lines = vec![
                format!("Guard hooks removed from {affected} app(s): {names}."),
                format!(
                    "Hook handlers removed from config files: {}.",
                    report.removed_hook_count.ok_or_else(invalid)?
                ),
            ];
            if let Some(dir) = report.backup_dir.as_deref().filter(|s| !s.is_empty()) {
                lines.push(format!("Backups of every modified file: {dir}"));
            }
            if report.status == "partial" {
                lines.push("Some hooks could not be removed; see `--json` for details, then re-run this command.".to_owned());
            }
            lines.push(format!(
                "Reinstall: {}",
                report
                    .reinstall_command
                    .as_deref()
                    .unwrap_or(REINSTALL_COMMAND)
            ));
            lines.join("\n")
        }
        _ => return Err(invalid()),
    };
    Ok(json!({"summary":summary}))
}

fn not_started_message(reason: Option<&str>) -> Option<&'static str> {
    match reason? {
        "native_hook_removal_controller_unavailable" => Some(
            "Guard did not start hook removal. Update Guard before trying again.",
        ),
        "native_hook_removal_preparation_failed" => Some(
            "Guard did not start hook removal. The request could not be prepared. See `--json` for details.",
        ),
        "native_hook_removal_request_too_large" => Some(
            "Guard did not start hook removal. The request exceeded the size limit.",
        ),
        "native_hook_removal_not_dispatched" => Some(
            "Guard did not start hook removal. The native controller refused the request. See `--json` for details.",
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::super::{run_command, SCHEMA};
    use super::*;

    #[test]
    fn partial_output_preserves_backups_and_excludes_diagnostics() {
        let mut wire = json!({"schema":SCHEMA,"op":"render-summary","summary":{
            "status":"partial","dry_run":false,"harnesses":[{"harness":"codex","error":"sensitive"},{"harness":"pi"}],
            "affected_harness_count":1,"removed_hook_count":2,"backup_dir":"copies"
        }});
        let bytes = run_command(wire.to_string().as_bytes()).unwrap();
        let reply: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(reply["summary"], concat!(
            "Guard hooks removed from 1 app(s): codex, pi.\n",
            "Hook handlers removed from config files: 2.\n",
            "Backups of every modified file: copies\n",
            "Some hooks could not be removed; see `--json` for details, then re-run this command.\n",
            "Reinstall: hol-guard install --all"
        ));
        wire["op"] = json!("sweep-file");
        wire["path"] = json!("/unused");
        assert!(run_command(wire.to_string().as_bytes()).is_err());
    }

    #[test]
    fn known_not_started_reasons_use_fixed_copy() {
        for (reason, message) in [
            (
                "native_hook_removal_controller_unavailable",
                "Guard did not start hook removal. Update Guard before trying again.",
            ),
            (
                "native_hook_removal_preparation_failed",
                "Guard did not start hook removal. The request could not be prepared. See `--json` for details.",
            ),
            (
                "native_hook_removal_request_too_large",
                "Guard did not start hook removal. The request exceeded the size limit.",
            ),
            (
                "native_hook_removal_not_dispatched",
                "Guard did not start hook removal. The native controller refused the request. See `--json` for details.",
            ),
        ] {
            let wire = json!({"schema":SCHEMA,"op":"render-summary","summary":{
                "status":"partial","dry_run":false,"harnesses":[{"harness":"codex","backup_error":"private diagnostic"}],
                "removed_hook_count":0,"reason":reason
            }});
            let bytes = run_command(wire.to_string().as_bytes()).unwrap();
            let reply: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(reply["summary"], message);
        }
        assert_eq!(not_started_message(Some("private diagnostic")), None);
    }

    #[test]
    fn tentative_location_is_only_used_for_an_unconfirmed_result_without_a_backup() {
        for (unconfirmed, confirmed, should_show) in [
            (true, None, true),
            (true, Some(""), true),
            (true, Some("verified"), false),
            (false, None, false),
        ] {
            let wire = json!({"schema":SCHEMA,"op":"render-summary","summary":{
                "status":"partial","dry_run":false,"harnesses":[{"harness":"pi"}],
                "removed_hook_count":0,"backup_dir":confirmed,"possible_backup_dir":"tentative",
                "outcome_unconfirmed":unconfirmed
            }});
            let bytes = run_command(wire.to_string().as_bytes()).unwrap();
            let reply: Value = serde_json::from_slice(&bytes).unwrap();
            let text = reply["summary"].as_str().unwrap();
            assert_eq!(text.contains("tentative"), should_show);
            assert_eq!(text.contains("verified"), confirmed == Some("verified"));
        }
    }

    #[test]
    fn unconfirmed_output_suggests_backup_location_without_claiming_success() {
        let wire = json!({"schema":SCHEMA,"op":"render-summary","summary":{
            "status":"partial","dry_run":false,"harnesses":[{"harness":"codex"}],
            "removed_hook_count":null,"backup_dir":"copies","outcome_unconfirmed":true
        }});
        let bytes = run_command(wire.to_string().as_bytes()).unwrap();
        let reply: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            reply["summary"],
            "Guard could not confirm hook removal for: codex.\nBackup copies may exist in: copies\nSee `--json` for details."
        );
    }
}
