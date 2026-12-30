//! Removal admission for the dashboard and disposition of completed CLI requests.

use super::{invalid, Request};
use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) const FEATURE: &str = "native-hook-removal-control-v1";
pub(crate) const CHECK_START_FEATURE: &str = "native-hook-removal-check-start-v1";
pub(crate) const CHECK_REPORT_FEATURE: &str = "native-hook-removal-check-report-v1";
pub(crate) const ACTION: &str = "hooks.remove";
const CONFIRMATION: &str = "remove-guard-hooks";
pub(crate) const GATE_REQUIRED: &str = "Removing every Guard hook requires the local approval gate. Enable it in Settings > Approval gate, or run `hol-guard hooks remove --all` in a terminal.";

#[derive(Deserialize)]
#[serde(tag = "surface", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Control {
    CheckReport {
        harnesses: Vec<String>,
        recovery: bool,
        report: Value,
    },
    CheckStart {
        harnesses: Vec<String>,
        now: String,
        source: String,
        prepared: Value,
    },
    Dashboard {
        dry_run: bool,
        confirm: Option<String>,
    },
    Cli {
        dry_run: bool,
        status: String,
        stop_daemon: bool,
    },
}

/// A fresh scan cannot carry previous results or controller transport. Check
/// the complete scope before asking any adapter to prepare uninstall facts.
fn check_start(
    harnesses: &[String],
    now: &str,
    source: &str,
    prepared: &Value,
) -> Result<Value, String> {
    let id = prepared["receipt_id"].as_str().ok_or_else(invalid)?;
    let workflow = &prepared["workflow"];
    if prepared.as_object().is_none_or(|fields| fields.len() != 2)
        || !super::controller::valid_receipt_id(id)
        || workflow.get("entries").is_some()
        || workflow.get("results").is_some()
    {
        return Err(invalid());
    }
    let progress = super::progress::Progress::decode(workflow.clone())?;
    if progress.now != now
        || progress.source != source
        || progress
            .initial_harnesses()?
            .any(|name| !harnesses.iter().any(|known| known == name))
    {
        return Err(invalid());
    }
    let targets = workflow["targets"].as_array().ok_or_else(invalid)?;
    for target in targets {
        let reasons = target["reasons"].as_array().ok_or_else(invalid)?;
        if reasons.is_empty()
            || reasons
                .iter()
                .any(|reason| reason == "hook_scan_unavailable")
        {
            return Err(invalid());
        }
    }
    Ok(json!({"checked_start": prepared}))
}

fn complete(dry_run: bool, status: &str) -> bool {
    matches!(
        (dry_run, status),
        (_, "nothing_to_remove") | (true, "planned") | (false, "removed")
    )
}

fn shutdown_requested(dry_run: bool, stop: bool) -> bool {
    !dry_run && stop
}

fn cli_reply(dry_run: bool, status: &str, stop: bool) -> Value {
    let success = complete(dry_run, status);
    json!({"success": success, "stop_daemon": success && shutdown_requested(dry_run, stop)})
}

fn dashboard_reply(dry_run: bool, confirmed: bool) -> Value {
    // Confirmation only admits a request to the fresh proof challenge.
    let action = match (dry_run, confirmed) {
        (true, _) => "preview",
        (false, true) => "require_proof",
        (false, false) => "confirmation_required",
    };
    json!({"action": action})
}

/// Keep parser construction independent of the resident. A launcher must
/// also bind a successful disposition to the actual report before shutdown.
pub(crate) fn cli_contract() -> Value {
    json!({
        "gate": {
            "action": ACTION,
            "confirmation": CONFIRMATION,
            "gate_required": GATE_REQUIRED,
            "subject": "all",
            "scope": "local-protection",
            "proof": ["terminal", "validate_grant"]
        },
        "parser": {
            "name": "hooks",
            "help": "Manage Guard hooks in harness configs",
            "dest": "hooks_command",
            "command": "remove",
            "description": "Remove every Guard hook from every known harness config (requires step-up)",
            "flags": [
                ["--all", "Accepted for clarity; removal always covers every known harness"],
                ["--stop-daemon", "Also stop the local Guard daemon after the hooks are removed"],
                ["--dry-run", "List what would be removed and change nothing"]
            ],
            "output": "--json"
        },
        "dashboard": ([false, true].map(|dry| {
            [false, true].map(|confirmed| dashboard_reply(dry, confirmed))
        })),
        "accepted": ([false, true].map(|dry| {
            [false, true].map(|stop| {
                let mut accepted = json!({});
                for status in ["nothing_to_remove", "planned", "removed"] {
                    if complete(dry, status) {
                        accepted[status] = cli_reply(dry, status, stop);
                    }
                }
                accepted
            })
        })),
    })
}

pub(super) fn answer(request: &Request) -> Result<Value, String> {
    if request.path.is_some()
        || !request.candidates.is_empty()
        || !request.roots.is_empty()
        || request.dry_run
    {
        return Err(invalid());
    }
    match request.control.as_ref().ok_or_else(invalid)? {
        Control::CheckReport {
            harnesses,
            recovery,
            report,
        } => {
            // Check only delivery facts. Never accept an acknowledgement from
            // an uncertain report, even if an older launcher attached one.
            let acknowledge = super::controller::validate_delivery(
                &json!({"report": report}),
                harnesses.iter().map(String::as_str),
                *recovery,
            )?;
            Ok(json!({"checked_report": report, "harnesses": harnesses,
                      "recovery": recovery, "acknowledge": acknowledge}))
        }
        Control::CheckStart {
            harnesses,
            now,
            source,
            prepared,
        } => check_start(harnesses, now, source, prepared),
        Control::Dashboard { dry_run, confirm } => Ok(dashboard_reply(
            *dry_run,
            confirm.as_deref() == Some(CONFIRMATION),
        )),
        Control::Cli {
            dry_run,
            status,
            stop_daemon,
        } => Ok(cli_reply(*dry_run, status, *stop_daemon)),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{run_command, SCHEMA};
    use super::*;

    fn decide(control: Value) -> Result<Value, String> {
        let wire = json!({"schema": SCHEMA, "op": "control", "control": control});
        let reply = run_command(wire.to_string().as_bytes())?;
        Ok(serde_json::from_slice(&reply).unwrap())
    }

    #[test]
    fn dashboard_never_authorizes_a_write() {
        for (dry, confirm, action) in [
            (true, "remove-guard-hooks", "preview"),
            (false, "remove-guard-hooks", "require_proof"),
            (false, " remove-guard-hooks", "confirmation_required"),
            (false, "", "confirmation_required"),
        ] {
            let answer =
                decide(json!({"surface":"dashboard","dry_run":dry,"confirm":confirm})).unwrap();
            assert_eq!(answer, json!({"action":action}));
        }
        assert!(decide(json!({"surface":"dashboard","dry_run":false,"stop_daemon":true})).is_err());
    }

    #[test]
    fn only_completed_writes_can_request_daemon_shutdown() {
        for (dry, status, success) in [
            (true, "planned", true),
            (true, "nothing_to_remove", true),
            (true, "removed", false),
            (false, "planned", false),
            (false, "removed", true),
            (false, "nothing_to_remove", true),
            (false, "partial", false),
            (false, "unknown", false),
        ] {
            for stop in [true, false] {
                let answer = decide(json!({
                    "surface":"cli","dry_run":dry,"status":status,"stop_daemon":stop
                }))
                .unwrap();
                assert_eq!(
                    answer,
                    json!({"success":success,"stop_daemon":stop && success && !dry})
                );
            }
        }
    }
}
