//! Assemble the desktop bootstrap display from bounded, text-free local facts.

use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) const COMMAND: &str = "desktop-bootstrap-projection";
pub(crate) const FEATURE: &str = "desktop-bootstrap-projection-v1";
const SCHEMA: &str = "guard.desktop-bootstrap-projection.v1";
const LIMIT: usize = 128 * 1024;
const MAX_ROWS: usize = 512;
const MAX_DISPLAY: usize = 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    active: bool,
    managed: i64,
    pending: i64,
    total_receipts: i64,
    cloud: Cloud,
    apps: Vec<App>,
    approvals: Vec<Approval>,
    receipts: Vec<Receipt>,
    resolved_count: Option<i64>,
    history_resolved_today: Vec<bool>,
    has_oldest: bool,
    receipt_summary: Option<[i64; 2]>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Cloud {
    Local,
    Waiting,
    Connected,
    Error,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Cli,
    Editor,
    Hosted,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct App {
    installed: bool,
    command: bool,
    managed: bool,
    artifacts: i64,
    warnings: i64,
    kind: Kind,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    id: bool,
    risk: u8,
    date_rank: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    id: bool,
    decision: u8,
    today: bool,
    date: bool,
}

impl App {
    fn state(&self, active: bool) -> (bool, &'static str, &'static str) {
        let detected = self.installed || self.command || self.artifacts > 0;
        let (state, detail) = if self.managed && !active {
            (
                "needs_repair",
                "Guard management is installed, but local enforcement is unavailable until the runtime is active.",
            )
        } else if self.managed && self.warnings == 0 {
            (
                "protected",
                "Guard management is installed and the latest local check is clean.",
            )
        } else if self.managed {
            (
                "needs_repair",
                "Guard management is installed, but the local configuration needs attention.",
            )
        } else if detected {
            (
                "detected",
                "The app was detected and can be connected to Guard.",
            )
        } else {
            ("not_installed", "The app was not detected on this machine.")
        };
        (detected, state, detail)
    }

    fn kind(&self) -> &'static str {
        match self.kind {
            Kind::Cli => "cli",
            Kind::Editor => "editor",
            Kind::Hosted => "hosted",
        }
    }
}

impl Cloud {
    fn display(&self) -> (&'static str, &'static str) {
        match self {
            Self::Local => (
                "not_connected",
                "Cloud is optional. Local protection remains available without it.",
            ),
            Self::Waiting => (
                "syncing",
                "Guard Cloud pairing is complete and the first sync is pending.",
            ),
            Self::Connected => ("connected", "Guard Cloud is connected."),
            Self::Error => (
                "error",
                "Guard Cloud needs attention. Local protection continues independently.",
            ),
        }
    }
}

fn risk(bits: u8) -> &'static str {
    if bits & 1 != 0 {
        "critical"
    } else if bits & 2 != 0 {
        "high"
    } else if bits & 4 != 0 {
        "medium"
    } else {
        "low"
    }
}

fn decision(bits: u8) -> &'static str {
    if bits & 1 != 0 {
        "blocked"
    } else if bits & 2 != 0 {
        "allowed"
    } else if bits & 4 != 0 {
        "review"
    } else {
        "observed"
    }
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    let invalid = || "desktop_bootstrap_projection_invalid".to_owned();
    if bytes.len() > LIMIT {
        return Err(invalid());
    }
    let r: Request = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if r.schema != SCHEMA
        || [
            r.apps.len(),
            r.approvals.len(),
            r.receipts.len(),
            r.history_resolved_today.len(),
        ]
        .into_iter()
        .any(|len| len > MAX_ROWS)
        || r.approvals
            .iter()
            .any(|a| a.risk > 7 || a.date_rank.is_some_and(|v| usize::from(v) >= MAX_ROWS))
        || r.receipts.iter().any(|v| v.decision > 7)
    {
        return Err(invalid());
    }
    let mut protected = 0i64;
    let mut needs_repair = false;
    let apps: Vec<_> = r.apps.iter().enumerate().map(|(index, app)| {
        let (detected, protection, detail) = app.state(r.active);
        if protection == "protected" { protected += 1; }
        needs_repair |= protection == "needs_repair";
        json!({"index": index, "detected": detected, "protection": protection, "detail": detail, "kind": app.kind()})
    }).collect();
    let enforcing = "Guard is active and enforcing local policy.";
    let (state, detail, status, message) = if r.managed == 0 {
        (
            "not_configured",
            "No detected app is currently managed by Guard.",
            "setup_required",
            "Connect a detected AI app to start local protection.",
        )
    } else if !r.active {
        (
            "degraded",
            "Guard-managed apps exist, but the local runtime is not active.",
            "attention_required",
            "Guard is installed, but the local runtime needs attention.",
        )
    } else if needs_repair || protected < r.managed {
        (
            "partial",
            "Some Guard-managed apps need repair or verification.",
            "attention_required",
            "Some protected apps need attention.",
        )
    } else if r.pending > 0 {
        (
            "protected",
            enforcing,
            "attention_required",
            "Guard is active. One or more requests need your decision.",
        )
    } else {
        (
            "protected",
            enforcing,
            "ready",
            "Guard is active and this machine is protected.",
        )
    };
    let approvals: Vec<_> = r.approvals.iter().enumerate().take(MAX_DISPLAY).filter(|(_, row)| row.id).map(|(index, row)| {
        json!({"index": index, "risk": risk(row.risk), "summary": "A protected local action needs your decision."})
    }).collect();
    let oldest = if r.has_oldest {
        None
    } else {
        r.approvals
            .iter()
            .enumerate()
            .filter_map(|(index, row)| row.date_rank.map(|rank| (rank, index)))
            .min()
            .map(|(_, index)| index)
    };
    let resolved = r.resolved_count.unwrap_or_else(|| {
        r.history_resolved_today
            .iter()
            .filter(|today| **today)
            .count() as i64
    });
    let receipts: Vec<_> = r.receipts.iter().enumerate().take(MAX_DISPLAY).filter(|(_, row)| row.id).map(|(index, row)| {
        let decision = decision(row.decision);
        json!({"index": index, "decision": decision, "summary": format!("Local Guard recorded a {decision} decision.")})
    }).collect();
    let ([blocked, approved], latest) = if let Some(summary) = r.receipt_summary {
        (summary, None)
    } else {
        (
            [
                r.receipts
                    .iter()
                    .filter(|row| row.today && decision(row.decision) == "blocked")
                    .count() as i64,
                r.receipts
                    .iter()
                    .filter(|row| row.today && decision(row.decision) == "allowed")
                    .count() as i64,
            ],
            r.receipts.iter().position(|row| row.date),
        )
    };
    let (cloud, cloud_detail) = r.cloud.display();
    Ok(json!({
        "schema": SCHEMA, "status": status, "message": message,
        "runtimeSource": if r.active { "adopted_running" } else { "external" },
        "daemon": {"running": r.active}, "protection": {"state": state, "detail": detail},
        "apps": apps, "pendingApprovals": approvals, "recentReceipts": receipts,
        "approvals": {"pending": r.pending, "resolvedToday": resolved, "oldestIndex": oldest},
        "receipts": {"total": r.total_receipts, "blockedToday": blocked, "approvedToday": approved, "latestIndex": latest},
        "cloud": {"status": cloud, "workspaceName": null, "detail": cloud_detail}
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> Value {
        json!({
            "schema": SCHEMA, "active": true, "managed": 1, "pending": 1,
            "total_receipts": 1, "cloud": "waiting",
            "apps": [{"installed": true, "command": false, "managed": true,
                      "artifacts": 0, "warnings": 0, "kind": "editor"}],
            "approvals": [{"id": true, "risk": 7, "date_rank": 1}, {"id": false, "risk": 0, "date_rank": 0}],
            "receipts": [{"id": true, "decision": 7, "today": true, "date": true}],
            "resolved_count": null, "history_resolved_today": [true, false, true],
            "has_oldest": false, "receipt_summary": null
        })
    }

    fn run(input: &Value) -> Result<Value, String> {
        project(&serde_json::to_vec(input).unwrap())
    }

    #[test]
    fn short_opcode_runs_only_the_pure_projection() {
        let payload = input().to_string();
        let request = json!({"op": "desktop_bootstrap_projection", "payload": payload});
        let reply = crate::hook_launch_cli::run_command(std::io::Cursor::new(
            serde_json::to_vec(&request).unwrap(),
        ))
        .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&reply).unwrap(),
            project(payload.as_bytes()).unwrap()
        );

        let invalid = json!({"op": "desktop_bootstrap_projection", "payload": payload, "command": ["unused"]});
        assert!(crate::hook_launch_cli::run_command(std::io::Cursor::new(
            serde_json::to_vec(&invalid).unwrap()
        ))
        .is_err());
    }

    #[test]
    fn classifies_protection_and_picks_display_rows_in_order() {
        let response = run(&input()).unwrap();
        assert_eq!(response["status"], "attention_required");
        assert_eq!(response["protection"]["state"], "protected");
        assert_eq!(response["apps"][0]["kind"], "editor");
        assert_eq!(response["cloud"]["status"], "syncing");
        assert_eq!(response["pendingApprovals"].as_array().unwrap().len(), 1);
        assert_eq!(response["pendingApprovals"][0]["risk"], "critical");
        assert_eq!(response["approvals"]["oldestIndex"], 1);
        assert_eq!(response["approvals"]["resolvedToday"], 2);
        assert_eq!(response["recentReceipts"][0]["decision"], "blocked");
        assert_eq!(response["receipts"]["blockedToday"], 1);
        assert_eq!(response["receipts"]["approvedToday"], 0);
        assert_eq!(response["receipts"]["latestIndex"], 0);
    }

    #[test]
    fn applies_display_cap_before_filter_and_honors_summary_overrides() {
        let mut request = input();
        let missing = json!({"id": false, "risk": 0, "date_rank": null});
        request["approvals"] = json!(vec![missing; MAX_DISPLAY]);
        request["approvals"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": true, "risk": 2, "date_rank": 0}));
        request["has_oldest"] = json!(true);
        request["resolved_count"] = json!(0);
        request["receipt_summary"] = json!([3, 9]);
        let response = run(&request).unwrap();
        assert_eq!(response["pendingApprovals"], json!([]));
        assert_eq!(response["approvals"]["oldestIndex"], Value::Null);
        assert_eq!(response["approvals"]["resolvedToday"], 0);
        assert_eq!(response["receipts"]["blockedToday"], 3);
        assert_eq!(response["receipts"]["approvedToday"], 9);
        assert_eq!(response["receipts"]["latestIndex"], Value::Null);
    }

    #[test]
    fn rejects_wrong_wire_shape_schema_and_bounds() {
        let mut request = input();
        request["schema"] = json!("wrong");
        assert!(run(&request).is_err());
        request = input();
        request["extra"] = json!(true);
        assert!(run(&request).is_err());
        request = input();
        request["approvals"][0]["risk"] = json!(8);
        assert!(run(&request).is_err());
        request = input();
        request["approvals"][0]["date_rank"] = json!(MAX_ROWS);
        assert!(run(&request).is_err());
        request = input();
        request["history_resolved_today"] = json!(vec![false; MAX_ROWS + 1]);
        assert!(run(&request).is_err());
        assert!(project(&vec![b' '; LIMIT + 1]).is_err());
    }
}
