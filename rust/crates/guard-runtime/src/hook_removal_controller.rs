//! Run the removal ledger in the launcher, with a distinct resident call for
//! each harness and no resubmission after an unanswered mutation.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::progress::{
    abandoned, finish, receipt, AbandonedWorkflow, FinishWorkflow, Progress, UnansweredTarget,
};
use super::{absolute, invalid};

#[path = "hook_removal_controller_report.rs"]
mod report;
pub(super) use report::validate_delivery;
use report::{display_report, display_unconfirmed_report};

pub(crate) const FEATURE: &str = "native-hook-removal-controller-v1";
pub(crate) const RECOVERY_REPORT_FEATURE: &str = "native-hook-removal-recovery-report-v1";
pub(crate) const LOCAL_TARGETS_FEATURE: &str = "native-hook-removal-local-targets-v1";
const TARGET_TIMEOUT: Duration = Duration::from_secs(60);
/// Bind each controller feature to exactly one launch operation. Only receipt
/// reads may fall back to an older runtime after a missing reply.
pub(super) fn transport() -> Value {
    json!({
        "command": super::COMMAND, "schema": super::SCHEMA,
        "driver": {
            "feature": super::driver::FEATURE,
            "command": [super::driver::COMMAND, "--stdio"],
            "max_frame": 4 * 1024 * 1024,
            "reply_limit": super::MAX_REQUEST_BYTES,
            "result": "report",
        },
        "input_limit": super::MAX_REQUEST_BYTES, "output_limit": 4 * 1024 * 1024,
        "target_seconds": TARGET_TIMEOUT.as_secs(), "read_seconds": 5,
        "receipt_key": "hook_removal_workflow_receipts",
        "launch": [
            {"feature": LOCAL_TARGETS_FEATURE, "op": "run-workflow-local"},
            {"feature": RECOVERY_REPORT_FEATURE, "op": "run-workflow"}
        ],
        "after_failure": ["launch", "recover"],
        "recovery": [
            {"feature": RECOVERY_REPORT_FEATURE, "bundled": true},
            {"feature": FEATURE, "bundled": false}
        ],
        "ack": receipt::ACK_FEATURE,
        "plan": super::PLAN_FEATURE, "post_state": super::POST_STATE_FEATURE,
        "preflight": [super::PREFLIGHT_FEATURE, super::START_FEATURE],
        "control": super::control::FEATURE,
        "check_start": super::control::CHECK_START_FEATURE,
        "check_report": super::control::CHECK_REPORT_FEATURE,
        "summary": [super::summary::FEATURE, super::summary::LOCATION_FEATURE],
        "summary_fields": ["status","dry_run","backup_dir","possible_backup_dir",
            "removed_hook_count","reinstall_command","affected_harness_count","outcome_unconfirmed","reason"]
    })
}

const TARGET_LOST: &str = "native hook removal result unavailable";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Controller {
    workflow: Progress,
    receipt_id: String,
    home: String,
    workspace: Option<String>,
    guard_home: String,
    transport: Option<Transport>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transport {
    #[serde(default)]
    compact_receipt: bool,
    resident_home: String,
    context: Map<String, Value>,
    facts: BTreeMap<String, Map<String, Value>>,
}

pub(super) fn valid_receipt_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl Controller {
    pub(super) fn acknowledge(&self, binding: &str) -> Result<(), String> {
        let receipt = receipt::ConfirmedWorkflow {
            initial: self.receipt_request(&self.workflow),
            acknowledgement: binding.to_owned(),
        };
        receipt::confirm(&receipt).map(|_| ())
    }

    pub(super) fn answer(&self, operation: &str) -> Result<Value, String> {
        let answer = match operation {
            "run-workflow" => self.run(false)?,
            "run-workflow-local" => self.run(true)?,
            "recover-workflow" => self.recover()?,
            _ => return Err(invalid()),
        };
        report::validate_delivery(
            &answer,
            self.workflow.initial_harnesses()?,
            operation == "recover-workflow",
        )?;
        Ok(answer)
    }

    fn validate(&self) -> Result<(), String> {
        absolute(&self.home)?;
        self.workspace.as_deref().map(absolute).transpose()?;
        absolute(&self.guard_home)?;
        let mut harnesses = self.workflow.initial_harnesses()?;
        if !valid_receipt_id(&self.receipt_id) {
            return Err(invalid());
        }
        if let Some(transport) = &self.transport {
            absolute(&transport.resident_home)?;
            if transport.facts.len() != harnesses.len()
                || !harnesses.all(|harness| transport.facts.contains_key(harness))
                || transport.context.get("home") != Some(&json!(self.home))
                || transport.context.get("workspace") != Some(&json!(self.workspace))
                || transport.context.get("guard_home") != Some(&json!(self.guard_home))
            {
                return Err(invalid());
            }
        }
        Ok(())
    }

    fn run(&self, local_targets: bool) -> Result<Value, String> {
        self.validate()?;
        let transport = self.transport.as_ref().ok_or_else(invalid)?;
        // An earlier resident may lack removal receipts. The local launcher
        // can take its own install locks, but cannot borrow a resident owner.
        if local_targets
            && transport.facts.values().any(|facts| {
                facts.contains_key("owner")
                    || facts
                        .get("held_dirs")
                        .is_some_and(|held| !held.as_array().is_some_and(Vec::is_empty))
            })
        {
            return Err(invalid());
        }
        self.drive(|harness, workflow| {
            let mut fields = transport.facts.get(harness).ok_or_else(invalid)?.clone();
            fields.extend([
                ("op".to_owned(), json!("hook_removal_workflow")),
                ("context".to_owned(), json!(transport.context)),
                ("harness".to_owned(), json!(harness)),
                ("workspace".to_owned(), json!(self.workspace)),
                ("workflow".to_owned(), json!(workflow)),
                ("workflow_receipt_id".to_owned(), json!(self.receipt_id)),
            ]);
            let args = Value::Object(fields);
            if local_targets {
                crate::harness_adapter::dispatch(&args).map_err(str::to_owned)
            } else {
                crate::context_assistance_client::runner_authority(
                    &transport.resident_home,
                    "harness_adapter",
                    args,
                    TARGET_TIMEOUT,
                )
            }
        })
    }

    fn drive(
        &self,
        mut dispatch: impl FnMut(&str, &Progress) -> Result<Value, String>,
    ) -> Result<Value, String> {
        let mut workflow = self.workflow.clone();
        while let Some(harness) = workflow.next_harness() {
            let answer = dispatch(harness, &workflow);
            let recover = self.receipt_request(&workflow);
            if let (Ok(answer), Ok(successor)) = (answer, receipt::acknowledged_successor(&recover))
            {
                if answer["workflow"] == json!(successor)
                    && answer["next_harness"] == json!(successor.next_harness())
                    && answer.get("next_harness").is_some()
                {
                    workflow = successor;
                    continue;
                }
            }
            let interrupted = receipt::InterruptedWorkflow {
                interrupted_workflow: recover,
                transport_error: TARGET_LOST.to_owned(),
            };
            let report = match receipt::observe_interrupted(&interrupted) {
                Ok(receipt::InterruptedReport::Observed(report)) => {
                    display_unconfirmed_report(report.clone(), Some(&report))
                }
                Ok(receipt::InterruptedReport::Finalizer(report)) => {
                    // This result did not observe a receipt for the unanswered
                    // target. Keep backup proof within the same known prefix.
                    let verified = self.read_only_report(workflow, Some(TARGET_LOST)).ok();
                    display_unconfirmed_report(report, verified.as_ref())
                }
                Err(_) => {
                    let report = self.read_only_report(workflow, Some(TARGET_LOST))?;
                    display_unconfirmed_report(report.clone(), Some(&report))
                }
            };
            return Ok(json!({"report": report}));
        }
        let finished = FinishWorkflow {
            workflow: workflow.clone(),
            home: self.home.clone(),
            workspace: self.workspace.clone(),
            guard_home: self.guard_home.clone(),
            transport_error: None,
            advancement_error: None,
            verify_report: false,
        };
        match finish(&finished) {
            Ok(report) if self.transport.as_ref().is_some_and(|t| t.compact_receipt) => {
                // A missing cleanup binding must not hide a completed removal.
                let acknowledgement =
                    receipt::completion_binding(&self.receipt_request(&workflow)).ok();
                Ok(json!({"report": display_report(report), "acknowledgement": acknowledgement}))
            }
            Ok(report) => {
                Ok(json!({"report": display_report(report), "completed_workflow": workflow}))
            }
            Err(_) => {
                let report = self.read_only_report(workflow, None)?;
                Ok(json!({"report": display_unconfirmed_report(report.clone(), Some(&report))}))
            }
        }
    }

    /// An unanswered controller may have finished more than one target.
    /// Observe all contiguous committed receipts without opening any new claims.
    fn recover(&self) -> Result<Value, String> {
        self.validate()?;
        if self.transport.is_some() {
            return Err(invalid());
        }
        let workflow = self.acknowledged_prefix(self.workflow.clone());
        let report = self.read_only_report(workflow, Some(TARGET_LOST))?;
        Ok(json!({"report": display_unconfirmed_report(report.clone(), Some(&report))}))
    }

    fn acknowledged_prefix(&self, mut workflow: Progress) -> Progress {
        while workflow.next_harness().is_some() {
            let Ok(next) = receipt::acknowledged_successor(&self.receipt_request(&workflow)) else {
                break;
            };
            workflow = next;
        }
        workflow
    }

    fn receipt_request(&self, workflow: &Progress) -> receipt::RecoverWorkflow {
        receipt::RecoverWorkflow {
            receipt_workflow: workflow.clone(),
            receipt_id: self.receipt_id.clone(),
            home: self.home.clone(),
            workspace: self.workspace.clone(),
            guard_home: self.guard_home.clone(),
        }
    }

    fn read_only_report(&self, workflow: Progress, error: Option<&str>) -> Result<Value, String> {
        let unanswered =
            workflow
                .next_harness()
                .zip(error)
                .map(|(harness, error)| UnansweredTarget {
                    harness: harness.to_owned(),
                    error: error.to_owned(),
                });
        abandoned(&AbandonedWorkflow {
            abandoned_workflow: workflow,
            guard_home: self.guard_home.clone(),
            unanswered,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::hook_removal_sweep::tests::claude_settings;

    #[test]
    fn interrupted_controller_keeps_confirmed_backups_without_dispatching_the_tail() {
        assert_interrupted_controller("codex");
    }

    #[test]
    fn interrupted_controller_confirms_the_backup_from_a_lost_first_reply() {
        assert_interrupted_controller("claude-code");
    }

    #[test]
    fn local_controller_refuses_resident_owned_targets_before_dispatch() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let guard = temp.path().join("guard");
        let settings = home.join(".claude/settings.json");
        fs::create_dir_all(settings.parent().unwrap()).unwrap();
        let original = claude_settings().to_string();
        fs::write(&settings, &original).unwrap();
        let controller: Controller = serde_json::from_value(json!({
            "receipt_id": "0123456789abcdef0123456789abcdef",
            "home": home,
            "guard_home": guard,
            "workflow": {
                "stamp": "20261217T000000Z",
                "now": "2026-12-17T00:00:00+00:00",
                "source": "default",
                "targets": [{"harness": "claude-code", "hook_count": 1, "reasons": []}],
            },
            "transport": {
                "resident_home": guard,
                "context": {"home": home, "workspace": null, "guard_home": guard},
                "facts": {"claude-code": {"owner": "fixture-owner"}},
            },
        }))
        .unwrap();

        assert_eq!(controller.run(true), Err(invalid()));
        assert_eq!(fs::read_to_string(settings).unwrap(), original);
        assert!(!guard.exists());
    }

    fn assert_interrupted_controller(lost_harness: &str) {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let guard = temp.path().join("guard");
        fs::create_dir(&guard).unwrap();
        #[cfg(windows)]
        crate::resident_state::protect_windows_private_path(&guard, true, &guard).unwrap();
        let config = home.join(".claude/settings.json");
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        let original = claude_settings().to_string();
        fs::write(&config, &original).unwrap();
        let targets = ["claude-code", "codex", "cursor"]
            .map(|harness| json!({"harness": harness, "hook_count": 1, "reasons": []}));
        let controller: Controller = serde_json::from_value(json!({
            "receipt_id": "0123456789abcdef0123456789abcdef",
            "home": home,
            "guard_home": guard,
            "workflow": {
                "stamp": "20261217T000000Z",
                "now": "2026-12-17T00:00:00+00:00",
                "source": "default",
                "targets": targets,
            },
        }))
        .unwrap();

        let before = controller.recover().unwrap();
        assert_eq!(before["report"]["outcome_unconfirmed"], true);
        assert_eq!(before["report"]["backup_dir"], Value::Null);
        assert_eq!(
            before["report"]["possible_backup_dir"],
            json!(guard.join("backups").join("hook-removal-20261217T000000Z"))
        );

        let mut dispatched = Vec::new();
        let result = controller
            .drive(|harness, workflow| {
                dispatched.push(harness.to_owned());
                let answer = crate::harness_adapter::dispatch(&json!({
                    "op": "hook_removal_workflow",
                    "harness": harness,
                    "context": {"home": home, "guard_home": guard, "user_home": home, "probes": false},
                    "workflow_receipt_id": controller.receipt_id,
                    "workflow": workflow,
                    "adapter_error": "fixture adapter unavailable",
                }))?;
                assert_eq!(answer["next_harness"], if harness == "claude-code" { "codex" } else { "cursor" });
                if harness == lost_harness {
                    return Err(TARGET_LOST.to_owned());
                }
                Ok(answer)
            })
            .unwrap();
        let lost_index = if lost_harness == "codex" { 1 } else { 0 };
        assert!(dispatched
            .iter()
            .map(String::as_str)
            .eq(["claude-code", "codex"].into_iter().take(lost_index + 1)));
        assert!(result.get("completed_workflow").is_none());
        let report = &result["report"];
        assert_eq!(report["status"], "partial");
        assert_eq!(report["outcome_unconfirmed"], true);
        assert_eq!(report["possible_backup_dir"], Value::Null);
        for key in ["removed_hook_count", "affected_harness_count", "remaining"] {
            assert_eq!(report[key], Value::Null);
        }
        assert_eq!(
            report["harnesses"][lost_index]["adapter_error"],
            "fixture adapter unavailable"
        );
        assert_eq!(
            report["harnesses"][lost_index + 1]["adapter_uninstall"],
            "skipped"
        );
        let backup = report["backups"][0]["backup_path"].as_str().unwrap();
        assert_eq!(fs::read_to_string(backup).unwrap(), original);
        let recovered = controller.recover().unwrap();
        assert_eq!(recovered["report"]["outcome_unconfirmed"], true);
        assert_eq!(recovered["report"]["backup_dir"], report["backup_dir"]);
        assert_eq!(recovered["report"]["possible_backup_dir"], Value::Null);
        for key in ["removed_hook_count", "affected_harness_count", "remaining"] {
            assert_eq!(recovered["report"][key], Value::Null);
        }
        assert_eq!(recovered["report"]["backups"], report["backups"]);
        assert_eq!(
            recovered["report"]["harnesses"][lost_index],
            report["harnesses"][lost_index]
        );
        assert_eq!(fs::read_to_string(backup).unwrap(), original);
    }
}
