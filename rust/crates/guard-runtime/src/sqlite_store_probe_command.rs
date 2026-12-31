//! Decode and dispatch bounded SQLite probe and recovery requests.

use std::io::Read;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::json;

use super::{
    evidence_recovery, quarantine, recovery_detail, recovery_schema, restore, State, PROBE_WAIT,
};

const COMMAND: &str = "sqlite-store-probe";
const SCHEMA: &str = "sqlite-store-probe.v1";
const MAX_REQUEST_BYTES: u64 = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    /// `detail` revalidates `path`; `restore` moves `quarantined` to `path`.
    op: String,
    path: String,
    #[serde(default)]
    guard_home: Option<String>,
    #[serde(default)]
    quarantined: Option<String>,
    #[serde(default)]
    quarantine_id: Option<String>,
    #[serde(default)]
    staged: Option<String>,
    #[serde(default)]
    recovery_facts: Option<crate::store_quarantine_forensics::Facts>,
    #[serde(default)]
    expected_stamp: Option<[i128; 4]>,
    #[serde(default)]
    evidence_recovery: Option<EvidenceRecovery>,
    /// The remaining connection budget of the caller's storage operation.
    wait_seconds: f64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceRecovery {
    code: String,
    store_key: Option<String>,
    accept_healthy: bool,
}

pub(crate) fn is_command(command: &str) -> bool {
    command == COMMAND
}

pub(crate) fn run_command(reader: impl Read) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "sqlite_store_probe_request_unreadable".to_owned())?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err("sqlite_store_probe_request_too_large".to_owned());
    }
    let invalid = || "sqlite_store_probe_request_invalid".to_owned();
    let request: Request = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    let wait = Duration::try_from_secs_f64(request.wait_seconds)
        .ok()
        .filter(|wait| !wait.is_zero())
        .ok_or_else(invalid)?;
    let path = absolute(&request.path).ok_or_else(invalid)?;
    if request.schema != SCHEMA {
        return Err(invalid());
    }
    let answer = match (
        request.op.as_str(),
        request.guard_home,
        request.quarantined,
        request.quarantine_id,
        request.staged,
        request.recovery_facts,
        request.expected_stamp,
        request.evidence_recovery,
    ) {
        ("detail", Some(guard_home), None, None, None, None, None, None) => {
            let guard_home = absolute(&guard_home).ok_or_else(invalid)?;
            let deadline = Instant::now().checked_add(wait).ok_or_else(invalid)?;
            let detail = recovery_detail(&path, &guard_home, deadline);
            json!({
                "proven_unusable": detail.proven_unusable,
                "first_state": detail.first_state.as_str(),
                "second_state": detail.second_state.map(State::as_str),
                "guard_home_accepts_write": detail.guard_home_accepts_write,
                "identity_stable": detail.identity_stable,
            })
        }
        ("restore", None, Some(quarantined), None, None, None, None, None) => {
            let quarantined = absolute(&quarantined).ok_or_else(invalid)?;
            json!({"restored": restore(&path, &quarantined, PROBE_WAIT.min(wait))})
        }
        (
            "quarantine",
            Some(guard_home),
            None,
            Some(quarantine_id),
            Some(staged),
            recovery_facts,
            expected_stamp,
            None,
        ) => {
            let guard_home = absolute(&guard_home).ok_or_else(invalid)?;
            let staged = absolute(&staged).ok_or_else(invalid)?;
            if path != guard_home.join("guard.db") {
                return Err(invalid());
            }
            quarantine::quarantine(
                &guard_home,
                &quarantine_id,
                &staged,
                recovery_facts,
                expected_stamp.map(quarantine::ExpectedStore::Stamp),
                wait,
            )?
            .reply
        }
        (
            "quarantine_fresh",
            Some(guard_home),
            None,
            Some(quarantine_id),
            Some(staged),
            recovery_facts,
            Some(expected_stamp),
            None,
        ) => {
            let guard_home = absolute(&guard_home).ok_or_else(invalid)?;
            let staged = absolute(&staged).ok_or_else(invalid)?;
            if path != guard_home.join("guard.db")
                || !crate::store_quarantine_forensics::quarantine_id_is_valid(&quarantine_id)
            {
                return Err(invalid());
            }
            let deadline = Instant::now().checked_add(wait).ok_or_else(invalid)?;
            recovery_schema::stage_fresh(&guard_home, &staged)?;
            quarantine::quarantine(
                &guard_home,
                &quarantine_id,
                &staged,
                recovery_facts,
                Some(quarantine::ExpectedStore::Stamp(expected_stamp)),
                deadline.saturating_duration_since(Instant::now()),
            )?
            .reply
        }
        ("resume_recovery", Some(guard_home), None, None, None, None, None, None) => {
            let guard_home = absolute(&guard_home).ok_or_else(invalid)?;
            if path != guard_home.join("guard.db") {
                return Err(invalid());
            }
            let deadline = Instant::now().checked_add(wait).ok_or_else(invalid)?;
            quarantine::resume(&guard_home, deadline)?.reply
        }
        (
            op @ ("recover_evidence" | "recover_evidence_with_scratch"),
            Some(guard_home),
            None,
            None,
            staged,
            None,
            None,
            Some(notice),
        ) => {
            let guard_home = absolute(&guard_home).ok_or_else(invalid)?;
            if path != guard_home.join("guard.db") {
                return Err(invalid());
            }
            let staged = staged
                .as_deref()
                .map(|path| {
                    let mut path = absolute(path).ok_or_else(invalid)?;
                    if op == "recover_evidence_with_scratch" {
                        path.push("guard.db");
                    }
                    recovery_schema::validate_staging_path(&guard_home, &path)
                        .ok_or_else(invalid)?;
                    Ok::<_, String>(path)
                })
                .transpose()?;
            let deadline = Instant::now().checked_add(wait).ok_or_else(invalid)?;
            evidence_recovery::recover_evidence_notice(
                &guard_home,
                &notice.code,
                notice.store_key.as_deref(),
                notice.accept_healthy,
                deadline,
                staged.as_deref(),
            )
            .unwrap_or_else(|| json!({"status": "unverified"}))
        }
        _ => return Err(invalid()),
    };
    serde_json::to_vec(&answer).map_err(|_| "sqlite_store_probe_response_unencodable".to_owned())
}

fn absolute(path: &str) -> Option<PathBuf> {
    let path = PathBuf::from(path);
    path.is_absolute().then_some(path)
}
