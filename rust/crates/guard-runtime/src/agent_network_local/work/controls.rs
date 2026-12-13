//! Only the local executor can acknowledge a control. The dashboard sees
//! the requested action and time, never the run binding or handoff.
use super::*;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(in crate::agent_network_local) struct Executor {
    run_digest: String,
    effect_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) launch_key: Option<guard_swarm::LaunchKey>,
}

impl Executor {
    pub(super) fn same_run(&self, body: &Value) -> bool {
        body["run_digest"] == self.run_digest
    }

    pub(super) fn from_start(body: &Value) -> Option<Self> {
        let run = body["run_digest"].as_str()?;
        let effect = body["effect_digest"].as_str()?;
        let launch_key = body
            .get("launch_key")
            .map(|value| serde_json::from_value(value.clone()))
            .transpose()
            .ok()?;
        (is_digest(run) && is_digest(effect)).then(|| Self {
            run_digest: run.into(),
            effect_digest: effect.into(),
            launch_key,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::agent_network_local) struct Control {
    id: String,
    action: String,
    requested_at: String,
    confirmed: bool,
}

#[cfg(feature = "agent_network_mls")]
pub(super) fn needs_wake(work: &WorkRecord, action: &str) -> bool {
    work.dispatch_key.is_some()
        && matches!(action, "pause" | "stop" | "cancel" | "expire")
        && work.control.as_ref().is_none_or(|c| c.action != action)
}

#[cfg(feature = "agent_network_mls")]
pub(super) fn wake_resident(home: &Path) {
    use super::super::resident_read::{lookup, Lookup};
    // Cancellation is asynchronous. Give the worker a chance to exit, then
    // collect its receipt. The heartbeat recovers slow or unavailable workers.
    if let Ok(Some(_)) = lookup(home, Lookup::SyncNetworkWork {}) {
        std::thread::sleep(std::time::Duration::from_millis(200));
        let _ = lookup(home, Lookup::SyncNetworkWork {});
    }
}

pub(super) fn pending(work: &WorkRecord) -> Option<Value> {
    let control = work.control.as_ref().filter(|c| !c.confirmed)?;
    Some(json!({"action":control.action,"requested_at":control.requested_at}))
}

#[cfg(feature = "agent_network_mls")]
pub(super) fn stopped(work: &mut WorkRecord) -> &'static str {
    let Some(control) = work.control.as_mut() else {
        return "stopped";
    };
    control.confirmed = true;
    match control.action.as_str() {
        "cancel" => "canceled",
        "expire" => "expired",
        _ => "stopped",
    }
}

#[cfg(feature = "agent_network_mls")]
pub(super) fn interrupted(work: &mut WorkRecord) {
    if let Some(control) = &mut work.control {
        if control.action == "pause" {
            control.confirmed = true;
        }
    }
    work.state = "paused".into();
}

pub(super) fn matches_executor(work: &WorkRecord, body: &Value) -> bool {
    work.executor.as_ref().is_some_and(|executor| {
        executor.same_run(body) && body["effect_digest"] == executor.effect_digest
    }) && work.handoff_digest.is_some()
        && work.handoff_digest.as_deref() == body["handoff_digest"].as_str()
}

// Older runs persisted a handoff but no executor identity. Keep their
// original result binding without allowing a newer run to opt out.
pub(super) fn legacy_handoff(work: &WorkRecord, body: &Value) -> bool {
    work.executor.is_none()
        && work.approved_effect.is_none()
        && work.handoff_digest.as_deref().is_some_and(is_digest)
        && work.handoff_digest.as_deref() == body["handoff_digest"].as_str()
        && body.get("run_digest").is_none()
        && body.get("effect_digest").is_none()
}

type Answer = (u16, Value);

fn conflict() -> Answer {
    (409, json!({"error":"work_control_conflict"}))
}

pub(super) fn view(work: &WorkRecord) -> Answer {
    let request = pending(work);
    (
        if request.is_some() { 202 } else { 200 },
        json!({
            "work_id":work.request.work_id,"state":work.state,"result_digest":work.result_digest,
            "pending_control":request,"plaintext":false
        }),
    )
}

pub(super) fn handle(
    home: &Path,
    state: &mut State,
    index: usize,
    action: &str,
    body: &Value,
) -> Option<Answer> {
    let work = &mut state.work[index];
    let running = matches!(work.state.as_str(), "running" | "paused" | "dispatching");
    if matches_executor(work, body) {
        let same_start = action == "start"
            && work.approval_digest.as_deref() == body["approval_digest"].as_str();
        let same_result = action == "result"
            && work.state == "completed"
            && work.result_digest.as_deref() == body["result_digest"].as_str();
        if same_start || same_result {
            return Some(view(work));
        }
    }
    match action {
        "control" | "control-receipt" => {
            let legacy = legacy_handoff(work, body)
                && work.approval_digest.as_deref().is_some_and(is_digest)
                && work.approval_digest.as_deref() == body["approval_digest"].as_str();
            if !legacy && !matches_executor(work, body) {
                return Some(conflict());
            }
            if action == "control" {
                let control = work.control.as_ref().filter(|c| !c.confirmed);
                return Some((200, json!({"control":control,"plaintext":false})));
            }
            let Some(control) = work.control.as_mut() else {
                return Some(conflict());
            };
            if body["control_id"] != control.id || body["action"] != control.action {
                return Some(conflict());
            }
            let expected = match control.action.as_str() {
                "pause" => "paused",
                "stop" => "stopped",
                "cancel" => "canceled",
                "expire" => "expired",
                _ => return Some(conflict()),
            };
            if body["state"] != expected {
                return Some(conflict());
            }
            if control.confirmed {
                return Some(view(work));
            }
            if !running {
                return Some(conflict());
            }
            work.state = expected.into();
            control.confirmed = true;
        }
        "pause" | "stop" | "cancel" | "expire" if running => {
            if let Some(control) = &work.control {
                if control.action == action {
                    return Some(view(work));
                }
                // A missing pause receipt must not prevent a stronger stop.
                if !control.confirmed && control.action != "pause" {
                    return Some(conflict());
                }
            }
            if action == "pause" && work.state != "running" {
                return Some(conflict());
            }
            if action == "expire"
                && !chrono::DateTime::parse_from_rfc3339(&work.request.deadline_at)
                    .is_ok_and(|d| d <= chrono::Utc::now())
            {
                return Some((409, json!({"error":"work_not_expired"})));
            }
            work.control = Some(Control {
                id: hex::encode(crate::encrypted_secret_store::random_bytes(32)),
                action: action.into(),
                requested_at: now(),
                confirmed: false,
            });
        }
        _ => return None,
    }
    work.updated_at = now();
    let answer = view(work);
    Some(match save(home, state) {
        Ok(()) => answer,
        Err(error) => (500, json!({"error":error})),
    })
}
