//! Removal admission for the dashboard and disposition of completed CLI requests.

use super::{invalid, Request};
use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) const FEATURE: &str = "native-hook-removal-control-v1";

#[derive(Deserialize)]
#[serde(tag = "surface", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Control {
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

pub(super) fn answer(request: &Request) -> Result<Value, String> {
    if request.path.is_some()
        || !request.candidates.is_empty()
        || !request.roots.is_empty()
        || request.dry_run
    {
        return Err(invalid());
    }
    match request.control.as_ref().ok_or_else(invalid)? {
        Control::Dashboard { dry_run, confirm } => {
            // Confirmation only admits a request to the fresh proof challenge.
            let action = if *dry_run {
                "preview"
            } else if confirm.as_deref() == Some("remove-guard-hooks") {
                "require_proof"
            } else {
                "confirmation_required"
            };
            Ok(json!({"action": action}))
        }
        Control::Cli {
            dry_run,
            status,
            stop_daemon,
        } => {
            let complete = matches!(
                (*dry_run, status.as_str()),
                (_, "nothing_to_remove") | (true, "planned") | (false, "removed")
            );
            Ok(json!({
                "success": complete,
                "stop_daemon": complete && !dry_run && *stop_daemon,
            }))
        }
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
