//! A start notification only records an existing local launch. A missing
//! reply must never cause a second dispatch or spend another handoff.
use super::*;
use crate::agent_network_local::resident_read::{lookup, Lookup};
use crate::package_authority_op::request_digest_with_limit;
use guard_swarm::{AgentState, LaunchKey, LaunchReceipt};

type Answer = (u16, Value);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    approval_digest: String,
    effect_digest: String,
    handoff_digest: String,
    #[serde(default)]
    run_digest: Option<String>,
    launch_key: Option<LaunchKey>,
}

fn conflict() -> Answer {
    (409, json!({"error":"work_handoff_conflict"}))
}

fn unknown() -> Answer {
    (503, json!({"error":"work_launch_unconfirmed"}))
}

pub(super) fn effect(work: &WorkRecord, key: &LaunchKey) -> Result<String, Answer> {
    let digest = match &work.origin {
        Some(origin) => request_digest_with_limit(
            &("guard-network-peer-launch/v1", origin, &work.request, key),
            8192,
        ),
        None => {
            request_digest_with_limit(&("guard-network-work-launch/v1", &work.request, key), 4096)
        }
    }
    .map_err(|_| conflict())?;
    digest
        .strip_prefix("sha256:")
        .map(str::to_owned)
        .ok_or_else(conflict)
}

fn live(home: &Path, key: &LaunchKey) -> Result<LaunchReceipt, Answer> {
    let payload = lookup(home, Lookup::LaunchReceipt { key })?.ok_or_else(unknown)?;
    let receipt = serde_json::from_value(payload["receipt"].clone()).map_err(|_| unknown())?;
    gate(home)?;
    Ok(receipt)
}

pub(super) fn reconcile(home: &Path, id: &str, body: &Value) -> Answer {
    if body.as_object().is_some_and(|object| object.is_empty()) {
        return dispatch::recover(home, id, |key| live(home, key)).unwrap_or_else(|answer| answer);
    }
    check(home, id, body, |key| live(home, key)).unwrap_or_else(|answer| answer)
}

pub(super) fn confirm_outcome(home: &Path, id: &str, action: &str, body: &Value) -> Answer {
    confirm(home, id, action, body, |key| live(home, key)).unwrap_or_else(|answer| answer)
}

fn confirm(
    home: &Path,
    id: &str,
    action: &str,
    body: &Value,
    read: impl FnOnce(&LaunchKey) -> Result<LaunchReceipt, Answer>,
) -> Result<Answer, Answer> {
    let key = {
        let _lock = NETWORK_STATE_LOCK.lock().map_err(|_| unknown())?;
        let mut state = load(home);
        let index = state
            .work
            .iter()
            .position(|w| w.request.work_id == id)
            .ok_or_else(|| (404, json!({"error":"not_found"})))?;
        let work = &state.work[index];
        if !controls::matches_executor(work, body) && !controls::legacy_handoff(work, body) {
            return Err(conflict());
        }
        // Check committed retries under the same lock. A new pending control
        // must never slip between observing an empty queue and acknowledging.
        if (action == "result" && work.state != "running")
            || (action == "control-receipt" && controls::pending(work).is_none())
        {
            return controls::handle(home, &mut state, index, action, body).ok_or_else(conflict);
        }
        work.executor
            .as_ref()
            .and_then(|executor| executor.launch_key.clone())
    };
    if let Some(key) = key {
        let receipt = read(&key)?;
        let observed = match (action, body["action"].as_str()) {
            ("result", _) => matches!(
                receipt.state,
                AgentState::Completed | AgentState::AwaitingInput
            ),
            ("control-receipt", Some("pause")) => receipt.state == AgentState::Interrupted,
            ("control-receipt", Some("stop" | "cancel" | "expire")) => {
                receipt.state == AgentState::Stopped
            }
            _ => false,
        };
        if !observed || body["run_digest"] != receipt.run_digest {
            return Err(conflict());
        }
    }
    Ok(update_work(home, id, action, body))
}

fn check(
    home: &Path,
    id: &str,
    body: &Value,
    read: impl FnOnce(&LaunchKey) -> Result<LaunchReceipt, Answer>,
) -> Result<Answer, Answer> {
    let start: Start = serde_json::from_value(body.clone())
        .map_err(|_| (400, json!({"error":"validation_failed"})))?;
    if !is_digest(&start.handoff_digest)
        || start
            .run_digest
            .as_deref()
            .is_some_and(|digest| !is_digest(digest))
        || !is_digest(&start.approval_digest)
    {
        return Err(conflict());
    }
    let key = {
        let _lock = NETWORK_STATE_LOCK.lock().map_err(|_| unknown())?;
        let state = load(home);
        let work = state
            .work
            .iter()
            .find(|w| w.request.work_id == id)
            .ok_or_else(|| (404, json!({"error":"not_found"})))?;
        if work.approval_digest.as_deref() != Some(&start.approval_digest)
            || work.approved_effect.as_deref() != Some(&start.effect_digest)
        {
            return Err(conflict());
        }
        let Some(key) = start.launch_key else {
            // Older executors recorded all four digests before launch keys
            // existed. Only return their committed view, never start work.
            if body.get("launch_key").is_none()
                && work
                    .executor
                    .as_ref()
                    .is_some_and(|executor| executor.launch_key.is_none())
                && controls::matches_executor(work, body)
            {
                return Ok(controls::view(work));
            }
            return Err((400, json!({"error":"validation_failed"})));
        };
        if effect(work, &key)? != start.effect_digest {
            return Err(conflict());
        }
        // A committed acknowledgement survives a resident restart.
        if let Some(executor) = &work.executor {
            if work.handoff_digest.as_ref() == Some(&start.handoff_digest)
                && (start.run_digest.is_none() || executor.same_run(body))
            {
                return Ok(controls::view(work));
            }
            return Err(conflict());
        }
        if work.state != "approved" {
            return Err(conflict());
        }
        key
    };
    // Do not hold the encrypted journal lock across resident IPC. The
    // transition rechecks approval, effect, deadline and uniqueness under lock.
    let receipt = read(&key)?;
    if !is_digest(&receipt.run_digest)
        || start
            .run_digest
            .as_ref()
            .is_some_and(|known| known != &receipt.run_digest)
        || !matches!(
            receipt.state,
            AgentState::Running
                | AgentState::AwaitingInput
                | AgentState::NeedsAttention
                | AgentState::Completed
        )
    {
        return Err(conflict());
    }
    // A lost launch reply leaves the host with only its pre-dispatch key.
    // Use the resident's digest even when the caller supplied a hint.
    let mut verified = body.clone();
    verified["run_digest"] = json!(receipt.run_digest);
    Ok(update_work(home, id, "start", &verified))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(home: &Path, id: &str) -> Value {
        let request = json!({
            "schema_version":guard_contracts::AGENT_NETWORK_WORK_SCHEMA_V1,
            "work_id":id,"mode":"run","capability_pack_digest":"1".repeat(64),
            "budget_units":12,"deadline_at":"2099-01-01T00:00:00Z",
            "cancellation_digest":"2".repeat(64)
        });
        assert_eq!(store_work_request(home, &request).0, 202);
        let key: LaunchKey = serde_json::from_value(json!({
            "request_id":id,"epoch":"this-resident","fingerprint":"e".repeat(64)
        }))
        .unwrap();
        let effect = effect(load(home).work.last().unwrap(), &key).unwrap();
        let body = json!({"approval_digest":"a".repeat(64),"effect_digest":effect,
            "handoff_digest":"b".repeat(64),"run_digest":"c".repeat(64),"launch_key":key});
        assert_eq!(update_work(home, id, "approve", &body).0, 200);
        body
    }

    fn active(_: &LaunchKey) -> Result<LaunchReceipt, Answer> {
        Ok(LaunchReceipt {
            run_digest: "c".repeat(64),
            state: AgentState::Running,
        })
    }

    #[test]
    fn uncertain_launch_requires_the_reviewed_resident_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let body = fixture(home, "first");
        for field in ["epoch", "request_id", "fingerprint"] {
            let mut changed = body.clone();
            changed["launch_key"][field] = json!("f".repeat(64));
            assert_eq!(
                check(home, "first", &changed, |_| panic!()),
                Err(conflict())
            );
        }
        let mut forged = body.clone();
        forged.as_object_mut().unwrap().remove("launch_key");
        assert_eq!(
            check(home, "first", &forged, |_| panic!()).unwrap_err().0,
            400
        );
        assert_eq!(
            check(home, "first", &body, |_| Err(unknown())),
            Err(unknown())
        );
        forged = body.clone();
        forged["run_digest"] = json!("d".repeat(64));
        assert_eq!(check(home, "first", &forged, active), Err(conflict()));
        for state in [
            AgentState::Observed,
            AgentState::Stopped,
            AgentState::Failed,
        ] {
            assert_eq!(
                check(home, "first", &body, |key| Ok(LaunchReceipt {
                    state,
                    ..active(key)?
                })),
                Err(conflict())
            );
        }
        assert_eq!(load(home).work[0].state, "approved");
        let mut body = body;
        body.as_object_mut().unwrap().remove("run_digest");
        assert_eq!(check(home, "first", &body, active).unwrap().0, 200);
        assert_eq!(check(home, "first", &forged, |_| panic!()), Err(conflict()));
        let replay = check(home, "first", &body, |_| panic!()).unwrap();
        assert_eq!(replay.1["state"], "running");
        for private in [
            "launch_key",
            "run_digest",
            "this-resident",
            "handoff_digest",
            "fingerprint",
        ] {
            assert!(!replay.1.to_string().contains(private));
        }
        let mut other = fixture(home, "second");
        other["handoff_digest"] = json!("d".repeat(64));
        assert_eq!(check(home, "second", &other, active).unwrap(), conflict());
    }

    #[test]
    fn completed_before_first_lookup_still_accepts_the_exact_result_once() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let mut body = fixture(home, "finished");
        let completed = |key: &LaunchKey| {
            Ok(LaunchReceipt {
                state: AgentState::Completed,
                ..active(key)?
            })
        };
        body.as_object_mut().unwrap().remove("run_digest");
        assert_eq!(check(home, "finished", &body, completed).unwrap().0, 200);
        body["run_digest"] = json!("c".repeat(64));
        body["result_digest"] = json!("f".repeat(64));
        let done = confirm(home, "finished", "result", &body, completed).unwrap();
        assert_eq!(done.1["state"], "completed");
        let replay = confirm(home, "finished", "result", &body, |_| panic!()).unwrap();
        assert_eq!(replay.1["result_digest"], body["result_digest"]);
        body["result_digest"] = json!("e".repeat(64));
        assert!(confirm(home, "finished", "result", &body, |_| panic!()).is_err());
    }

    #[test]
    fn acknowledged_controls_and_results_follow_the_bound_resident() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let mut body = fixture(home, "control");
        assert_eq!(check(home, "control", &body, active).unwrap().0, 200);
        body.as_object_mut().unwrap().remove("launch_key");
        body["result_digest"] = json!("d".repeat(64));
        assert_eq!(
            confirm(home, "control", "result", &body, active),
            Err(conflict())
        );
        assert_eq!(update_work(home, "control", "stop", &json!({})).0, 202);
        let pending = update_work(home, "control", "control", &body).1;
        body["control_id"] = pending["control"]["id"].clone();
        body["action"] = json!("stop");
        body["state"] = json!("stopped");
        let notify = |state| {
            confirm(home, "control", "control-receipt", &body, |key| {
                assert_eq!(serde_json::to_value(key).unwrap()["request_id"], "control");
                Ok(LaunchReceipt {
                    state,
                    ..active(key)?
                })
            })
        };
        assert_eq!(notify(AgentState::Stopping), Err(conflict()));
        assert_eq!(notify(AgentState::Interrupted), Err(conflict()));
        assert!(controls::pending(&load(home).work[0]).is_some());
        assert_eq!(notify(AgentState::Stopped).unwrap().1["state"], "stopped");
        assert_eq!(
            confirm(home, "control", "control-receipt", &body, |_| panic!())
                .unwrap()
                .1["state"],
            "stopped"
        );
    }

    #[test]
    fn legacy_start_retry_requires_all_four_committed_digests() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let mut body = fixture(home, "legacy");
        body.as_object_mut().unwrap().remove("launch_key");
        assert_eq!(update_work(home, "legacy", "start", &body).0, 200);
        let retry = |input: &Value| check(home, "legacy", input, |_| panic!());
        assert_eq!(retry(&body).unwrap().1["state"], "running");
        for field in [
            "approval_digest",
            "effect_digest",
            "handoff_digest",
            "run_digest",
        ] {
            let mut changed = body.clone();
            changed[field] = json!("d".repeat(64));
            assert!(retry(&changed).is_err());
        }
    }

    #[test]
    fn cancellation_during_lookup_cannot_resurrect_work() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let body = fixture(home, "cancel");
        let answer = check(home, "cancel", &body, |key| {
            assert_eq!(update_work(home, "cancel", "cancel", &json!({})).0, 200);
            active(key)
        });
        assert_eq!(answer.unwrap().0, 409);
        assert_eq!(load(home).work[0].state, "canceled");
    }
}
