//! Pure presentation of a previously decided, redacted Guard run.

use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) const COMMAND: &str = "guard-run-presentation";
pub(crate) const FEATURE: &str = "guard-run-presentation-v1";
const SCHEMA: &str = "guard.run-presentation.v1";
const MAX_INPUT: usize = 256 * 1024;
const MAX_ROWS: usize = 512;
const MAX_FIELDS: usize = 32;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    blocked: bool,
    launched: bool,
    dry_run: bool,
    authority_error: bool,
    repair_guidance: bool,
    custom_outcome: bool,
    approval_url: bool,
    review_hint: bool,
    rerun_command: bool,
    diff_command: bool,
    approvals_command: bool,
    artifacts: Vec<Artifact>,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Policy {
    Missing,
    Allow,
    Review,
    Reapprove,
    Sandbox,
    Block,
    Other,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Field {
    FirstSeen,
    Removed,
    Prompt,
    FileRead,
    Command,
    Args,
    Url,
    Transport,
    Publisher,
    SourceScope,
    EnvKeys,
    Other,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    identity: u16,
    action: Option<u16>,
    label: Option<u16>,
    policy: Policy,
    changed: bool,
    fields: Vec<Field>,
    reason: bool,
    risk_summary: bool,
    risk_headline: bool,
}

impl Artifact {
    fn needs_review(&self) -> bool {
        matches!(
            self.policy,
            Policy::Review | Policy::Reapprove | Policy::Sandbox | Policy::Block
        )
    }

    fn only(&self, field: Field) -> bool {
        !self.fields.is_empty() && self.fields.iter().all(|entry| *entry == field)
    }

    fn risk(&self) -> Option<&'static str> {
        if self.risk_summary {
            Some("risk_summary")
        } else if self.risk_headline {
            Some("risk_headline")
        } else {
            None
        }
    }

    fn change(&self) -> &'static str {
        let has = |field| self.fields.contains(&field);
        if self.only(Field::FirstSeen) {
            "new"
        } else if self.only(Field::Removed) {
            "removed"
        } else if has(Field::Prompt) {
            "prompt"
        } else if has(Field::FileRead) {
            "file_read"
        } else if has(Field::Command) || has(Field::Args) {
            "command"
        } else if has(Field::Url) || has(Field::Transport) {
            "target"
        } else if has(Field::Publisher) || has(Field::SourceScope) {
            "publisher"
        } else if has(Field::EnvKeys) {
            "env"
        } else {
            match self.fields.len() {
                0 => "none",
                1 => "one",
                2 => "two",
                _ => "many",
            }
        }
    }

    fn reason(&self) -> &'static str {
        if self.reason {
            return "provided";
        }
        match self.policy {
            Policy::Allow => "allowed",
            Policy::Block => "blocked",
            Policy::Sandbox => "sandbox",
            _ => "review",
        }
    }
}

impl Request {
    fn title(&self) -> &'static str {
        match (self.authority_error, self.blocked, self.dry_run) {
            (true, _, _) => "Launch refused: inconsistent decision",
            (_, true, true) => "Dry run paused for review",
            (_, true, false) => "Blocked before launch",
            (_, false, true) => "Dry run complete",
            _ => "Launch allowed",
        }
    }

    fn outcome(&self) -> Option<&'static str> {
        if self.authority_error && self.custom_outcome {
            return None;
        }
        Some(match (self.blocked, self.dry_run, self.launched) {
            (true, true, _) => "Guard found artifacts that need review before a real launch.",
            (true, false, _) => {
                "Guard paused the launch until you review the artifacts that need attention."
            }
            (false, true, _) => "Guard reviewed the current config without launching the harness.",
            (false, false, true) => "Guard approved the launch and handed control to the harness.",
            _ => "Guard finished the check without launching the harness.",
        })
    }

    fn steps(&self) -> Vec<Value> {
        let step =
            |title, command, detail| json!({"title": title, "command": command, "detail": detail});
        let rerun = if self.rerun_command {
            "rerun"
        } else {
            "run_default"
        };
        let diff = if self.diff_command {
            "diff"
        } else {
            "diff_default"
        };
        let approvals = if self.approvals_command {
            "approvals"
        } else {
            "approvals_default"
        };
        if self.repair_guidance {
            return vec![step("Repair and rescan Guard authority", "doctor_default",
                Some("Guard refused to use contradictory decision fields. Diagnose or repair the local Guard installation, then retry the original guarded command."))];
        }
        if self.blocked && self.dry_run {
            let mut steps = vec![step("Resolve the blocked launch", rerun, (!self.review_hint).then_some(
                "Rerun without --dry-run to review the full blocker set and continue into the harness launch."))];
            if self.approval_url {
                steps.push(step("Open the approvals queue", approvals, Some(
                    "Review any queued approval requests after the prompt appears, then retry the guarded command.")));
            }
            steps.push(step("Inspect only the changed config entries (optional)", diff, Some(
                "See the config-level diff only. This view can omit policy-only blockers Guard still needs you to review.")));
            return steps;
        }
        if self.blocked && self.review_hint {
            let command = if self.approval_url { approvals } else { rerun };
            return vec![step("Resolve the blocked launch", command, None)];
        }
        if self.dry_run {
            return vec![step("Launch for real", rerun, Some(
                "Dry run finished cleanly; rerun without --dry-run when you are ready to launch."))];
        }
        Vec::new()
    }

    fn artifacts(&self) -> (Vec<Value>, Option<usize>) {
        if self.authority_error {
            return (Vec::new(), None);
        }
        let visible = self
            .artifacts
            .iter()
            .enumerate()
            .filter(|(_, row)| row.changed || row.needs_review())
            .collect::<Vec<_>>();
        let count = self
            .blocked
            .then(|| visible.iter().filter(|(_, row)| row.needs_review()).count());
        let mut used = vec![false; visible.len()];
        let mut rows = Vec::new();
        for (i, &(index, row)) in visible.iter().enumerate() {
            if used[i] {
                continue;
            }
            let target = if row.only(Field::FirstSeen) {
                Some(Field::Removed)
            } else if row.only(Field::Removed) {
                Some(Field::FirstSeen)
            } else {
                None
            };
            let partner = target.and_then(|field| {
                visible
                    .iter()
                    .enumerate()
                    .skip(i + 1)
                    .find(|(j, (_, next))| {
                        !used[*j]
                            && row.identity == next.identity
                            && next.only(field)
                            && row.action.is_none_or(|_| row.action == next.action)
                            && row.label.is_none_or(|_| row.label == next.label)
                    })
            });
            let (primary, change, reason, risk) = if let Some((j, &(other_index, other))) = partner
            {
                used[j] = true;
                let (primary, chosen, secondary, alternate) = if row.only(Field::FirstSeen) {
                    (index, row, other_index, other)
                } else {
                    (other_index, other, index, row)
                };
                let risk = chosen
                    .risk()
                    .map(|key| (primary, key))
                    .or_else(|| alternate.risk().map(|key| (secondary, key)));
                (primary, "replaced", "replaced", risk)
            } else {
                (
                    index,
                    row.change(),
                    row.reason(),
                    row.risk().map(|key| (index, key)),
                )
            };
            rows.push(json!({"index": primary, "change": change, "reason": reason, "risk": risk}));
        }
        (rows, count)
    }
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    let invalid = || "run_presentation_invalid".to_owned();
    if bytes.len() > MAX_INPUT {
        return Err(invalid());
    }
    let request: Request = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if request.schema != SCHEMA
        || request.artifacts.len() > MAX_ROWS
        || request
            .artifacts
            .iter()
            .any(|row| row.fields.len() > MAX_FIELDS)
    {
        return Err(invalid());
    }
    let (rows, needs_review) = request.artifacts();
    Ok(
        json!({"schema": SCHEMA, "title": request.title(), "outcome": request.outcome(),
        "needs_review": needs_review, "artifacts": rows, "steps": request.steps()}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project_fixture(
        blocked: bool,
        dry_run: bool,
        authority_error: bool,
        artifacts: Vec<Value>,
    ) -> Value {
        let request = json!({"schema": SCHEMA, "blocked": blocked, "launched": !blocked && !dry_run,
            "dry_run": dry_run, "authority_error": authority_error, "repair_guidance": authority_error,
            "custom_outcome": authority_error, "approval_url": blocked, "review_hint": blocked,
            "rerun_command": true, "diff_command": false, "approvals_command": false, "artifacts": artifacts});
        project(&serde_json::to_vec(&request).unwrap()).unwrap()
    }

    fn artifact(
        identity: u16,
        fields: &[&str],
        action: &str,
        reason: bool,
        risk_summary: bool,
    ) -> Value {
        json!({"identity": identity, "action": 1, "label": null, "policy": action,
            "changed": false, "fields": fields, "reason": reason, "risk_summary": risk_summary,
            "risk_headline": false})
    }

    #[test]
    fn short_opcode_runs_only_the_pure_projection() {
        let input = json!({"schema": SCHEMA, "blocked": false, "launched": true,
            "dry_run": false, "authority_error": false, "repair_guidance": false,
            "custom_outcome": false, "approval_url": false, "review_hint": false,
            "rerun_command": false, "diff_command": false, "approvals_command": false,
            "artifacts": []})
        .to_string();
        let request = json!({"op": "run_presentation", "payload": input});
        let reply = crate::hook_launch_cli::run_command(std::io::Cursor::new(
            serde_json::to_vec(&request).unwrap(),
        ))
        .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&reply).unwrap(),
            project(input.as_bytes()).unwrap()
        );

        let invalid = json!({"op": "run_presentation", "payload": input, "command": ["unused"]});
        assert!(crate::hook_launch_cli::run_command(std::io::Cursor::new(
            serde_json::to_vec(&invalid).unwrap()
        ))
        .is_err());
    }

    #[test]
    fn blocked_dry_run_projects_replacement_and_ordered_guidance() {
        let result = project_fixture(
            true,
            true,
            false,
            vec![
                artifact(0, &["removed"], "review", false, true),
                artifact(0, &["first_seen"], "review", false, false),
                artifact(1, &["first_seen"], "allow", false, false),
                artifact(2, &["prompt", "command"], "block", true, false),
            ],
        );
        assert_eq!(result["title"], "Dry run paused for review");
        assert_eq!(result["needs_review"], 3);
        assert_eq!(
            result["artifacts"],
            json!([
                {"index": 1, "change": "replaced", "reason": "replaced", "risk": [0, "risk_summary"]},
                {"index": 3, "change": "prompt", "reason": "provided", "risk": null},
            ])
        );
        assert_eq!(result["steps"][0]["command"], "rerun");
        assert!(result["steps"][0]["detail"].is_null());
        assert_eq!(result["steps"][1]["command"], "approvals_default");
        assert_eq!(result["steps"][2]["command"], "diff_default");
    }

    #[test]
    fn refusal_suppresses_artifacts_and_allowed_outcome_keeps_empty_steps() {
        let refused = project_fixture(
            true,
            false,
            true,
            vec![artifact(1, &["command"], "block", false, false)],
        );
        assert_eq!(refused["title"], "Launch refused: inconsistent decision");
        assert!(refused["outcome"].is_null());
        assert!(refused["needs_review"].is_null());
        assert_eq!(refused["artifacts"], json!([]));
        assert_eq!(refused["steps"][0]["command"], "doctor_default");

        let allowed = project_fixture(false, false, false, vec![]);
        assert_eq!(allowed["title"], "Launch allowed");
        assert_eq!(
            allowed["outcome"],
            "Guard approved the launch and handed control to the harness."
        );
        assert_eq!(allowed["steps"], json!([]));
    }

    #[test]
    fn projection_rejects_extra_raw_payload_and_oversized_requests() {
        assert!(project(&vec![b' '; MAX_INPUT + 1]).is_err());
        assert!(serde_json::from_value::<Artifact>(json!({
            "identity": 0, "action": null, "label": null, "policy": "allow", "changed": false,
            "fields": [], "reason": false, "risk_summary": false, "risk_headline": false, "path": "/fixture"
        })).is_err());
    }
}
