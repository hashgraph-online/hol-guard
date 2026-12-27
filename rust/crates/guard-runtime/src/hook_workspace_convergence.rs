//! Choose the next workspace publication step from a publisher observation.

use std::io::{BufRead, Write};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const NUDGE_INTERVAL: Duration = Duration::from_millis(500);
pub(crate) const MAX_PUBLICATION_WAIT: Duration = Duration::from_secs(25);
/// The shortest wait a step can ask for. With less than this left, `select`
/// refuses because the time is used up, not because the publisher failed.
pub(crate) const MIN_PUBLICATION_WAIT: Duration = Duration::from_millis(1);
pub(crate) const DRIVER_FEATURE: &str = "native-hook-workspace-convergence-driver-v3";
pub(crate) const LEGACY_DRIVER_FEATURE: &str = "native-hook-workspace-convergence-driver-v2";
pub(crate) const DRIVER_COMMAND: &str = "hook-workspace-convergence";
const DRIVER_INVALID: &str = "hook_workspace_convergence_driver_invalid";
const MAX_FRAME: u64 = 32 * 1024;
pub(crate) const MAX_FAILURE_STREAK: u64 = 1_000_000;
pub(crate) const MAX_ERROR_LENGTH: usize = 128;
const BEGIN: &str = "begin";
const CONFIRM: &str = "confirm";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DriverRequest {
    remaining_ms: u64,
    binding_required: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    workspace_preparation: Option<Preparation>,
    workspace_convergence: Option<Convergence>,
    workspace_registration: Option<Registration>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingConfirmation {
    acknowledged: bool,
}

/// Binds a convergence step to the publisher that registered its workspace.
#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct RegistrationReceipt {
    publisher: String,
    workspace: String,
}

impl RegistrationReceipt {
    pub(crate) fn valid(&self) -> bool {
        !self.workspace.is_empty()
            && self.workspace.len() <= guard_policy_snapshot::DIRECT_LANE_MAX_PATH_BYTES
            && !self.workspace.contains('\0')
            && self.publisher.len() == 32
            && self
                .publisher
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, untagged)]
pub(crate) enum Registration {
    Registered { receipt: RegistrationReceipt },
    Required { receipt: () },
}

pub(crate) enum RegistrationStep {
    Continue(Option<RegistrationReceipt>),
    Begin,
    Refuse,
}

/// Both drivers must settle the receipt before accepting even a ready ACK.
/// A legacy publisher can omit receipts until it has supplied its first one.
pub(crate) fn registration_step(
    observed: Option<Registration>,
    expected: Option<&RegistrationReceipt>,
    after_begin: bool,
    remaining: Duration,
) -> Result<RegistrationStep, &'static str> {
    match observed {
        None if expected.is_none() => return Ok(RegistrationStep::Continue(None)),
        Some(Registration::Registered { receipt }) => {
            if !receipt.valid() {
                return Err(DRIVER_INVALID);
            }
            if after_begin || expected == Some(&receipt) {
                return Ok(RegistrationStep::Continue(Some(receipt)));
            }
        }
        None | Some(Registration::Required { receipt: () }) => {}
    }
    Ok(if after_begin || remaining.is_zero() {
        RegistrationStep::Refuse
    } else {
        RegistrationStep::Begin
    })
}

/// Drive an in-process publisher over stdio. Only its condition waits and
/// current ACK observations cross the boundary.
pub(crate) fn run_driver(mut input: impl BufRead, mut output: impl Write) -> Result<(), String> {
    let request: DriverRequest = read_frame(&mut input)?;
    if request.remaining_ms == 0 {
        return write_frame(&mut output, &json!({"outcome": "refused"}));
    }
    let deadline =
        Instant::now() + Duration::from_millis(request.remaining_ms).min(MAX_PUBLICATION_WAIT);
    let mut step = json!({"action": BEGIN});
    let mut after_begin = true;
    let mut expected = None;
    let outcome = loop {
        write_frame(&mut output, &step)?;
        let observation: Observation = read_frame(&mut input)?;
        let Some((mut preparation, convergence)) = observation
            .workspace_preparation
            .zip(observation.workspace_convergence)
        else {
            break "unavailable";
        };
        if convergence.closed {
            break "refused";
        }
        expected = match registration_step(
            observation.workspace_registration,
            expected.as_ref(),
            after_begin,
            deadline.saturating_duration_since(Instant::now()),
        )? {
            RegistrationStep::Continue(receipt) => receipt,
            RegistrationStep::Refuse => break "refused",
            RegistrationStep::Begin => {
                after_begin = true;
                expected = None;
                step = json!({"action": BEGIN});
                continue;
            }
        };
        if request.binding_required && preparation.ready() {
            if Instant::now() >= deadline {
                break "refused";
            }
            write_frame(&mut output, &json!({"action": CONFIRM}))?;
            let confirmation: BindingConfirmation = read_frame(&mut input)?;
            if confirmation.acknowledged && Instant::now() < deadline {
                break "acknowledged";
            }
            // Another publication withdrew the first ACK. Continue under the
            // original budget, using the existing registration.
            preparation.acknowledged = false;
        }
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .as_millis();
        let planner = DirectWorkspaceStep {
            workspace_preparation: preparation,
            workspace_convergence: convergence,
            remaining_ms: u64::try_from(remaining).unwrap_or(0),
            after_begin,
        };
        step = planner.response()?;
        match step["action"].as_str() {
            Some("ready") => break "ready",
            Some("refuse") => break "refused",
            Some("wait" | "retry") => {
                after_begin = false;
                if let Some(receipt) = &expected {
                    step["workspace_registration"] = json!({"receipt": receipt});
                }
            }
            _ => return Err(DRIVER_INVALID.into()),
        }
    };
    write_frame(&mut output, &json!({"outcome": outcome}))
}

fn read_frame<T: serde::de::DeserializeOwned>(input: &mut impl BufRead) -> Result<T, String> {
    let mut frame = Vec::new();
    std::io::Read::take(input, MAX_FRAME + 1)
        .read_until(b'\n', &mut frame)
        .map_err(|_| DRIVER_INVALID)?;
    if frame.len() as u64 > MAX_FRAME || !frame.ends_with(b"\n") {
        return Err(DRIVER_INVALID.into());
    }
    serde_json::from_slice(&frame).map_err(|_| DRIVER_INVALID.into())
}

fn write_frame(output: &mut impl Write, message: &Value) -> Result<(), String> {
    let frame = serde_json::to_vec(message).map_err(|_| DRIVER_INVALID)?;
    if frame.len() as u64 >= MAX_FRAME {
        return Err(DRIVER_INVALID.into());
    }
    output
        .write_all(&frame)
        .and_then(|()| output.write_all(b"\n"))
        .and_then(|()| output.flush())
        .map_err(|_| DRIVER_INVALID.into())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Preparation {
    acknowledged: bool,
    covered_by_ack: bool,
    overlay_pending: bool,
}

impl Preparation {
    pub(crate) fn ready(&self) -> bool {
        self.acknowledged && (self.covered_by_ack || !self.overlay_pending)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Convergence {
    pub(crate) closed: bool,
    can_wait: bool,
    can_nudge: bool,
    pub(crate) last_error: Option<String>,
    pub(crate) resident_failure_streak: u64,
    pub(crate) remaining_ms: u64,
}

#[derive(Debug, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub(crate) enum Step {
    Ready,
    Refuse,
    Wait { wait_ms: u64 },
    Retry { wait_ms: u64 },
}

pub(crate) fn select(
    facts: &Preparation,
    progress: &Convergence,
    remaining: Duration,
    after_begin: bool,
    allow_late_ready: bool,
) -> Step {
    if progress.closed {
        return Step::Refuse;
    }
    if facts.ready() && (allow_late_ready || !remaining.is_zero()) {
        return Step::Ready;
    }
    if !progress.can_wait
        || !crate::hook_policy_admission_op::waits_for_ack(
            progress.last_error.as_deref(),
            progress.resident_failure_streak,
        )
    {
        return Step::Refuse;
    }
    let wait = if progress.can_nudge {
        remaining.min(NUDGE_INTERVAL)
    } else {
        remaining
    };
    let wait_ms = u64::try_from(wait.as_millis()).unwrap_or_default();
    match (wait_ms, after_begin) {
        (0, _) => Step::Refuse,
        (_, true) => Step::Wait { wait_ms },
        (_, false) => Step::Retry { wait_ms },
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectWorkspaceStep {
    workspace_preparation: Preparation,
    workspace_convergence: Convergence,
    remaining_ms: u64,
    after_begin: bool,
}

impl DirectWorkspaceStep {
    pub(crate) fn response(&self) -> Result<Value, String> {
        let progress = &self.workspace_convergence;
        if progress.resident_failure_streak > MAX_FAILURE_STREAK
            || progress.last_error.as_ref().is_some_and(|error| {
                error.len() > MAX_ERROR_LENGTH || error.chars().any(char::is_control)
            })
        {
            return Err("hook_workspace_convergence_payload_invalid".to_owned());
        }
        // A direct publisher without a retry nudge uses one condition wait
        // for the whole remaining budget. It can still report an ACK on return.
        let remaining = if self.after_begin || progress.can_nudge {
            Duration::from_millis(self.remaining_ms.min(progress.remaining_ms))
                .min(MAX_PUBLICATION_WAIT)
        } else {
            Duration::ZERO
        };
        let step = select(
            &self.workspace_preparation,
            progress,
            remaining,
            self.after_begin,
            true,
        );
        serde_json::to_value(step).map_err(|_| "hook_workspace_convergence_response_invalid".into())
    }
}

// Publish the call order for hosts that own the publisher condition variable.
// Re-entry into either Rust driver while a publisher lock is held can deadlock.
fn publisher_program(begin: bool, retry: bool, receipts: bool) -> Vec<&'static str> {
    let mut calls = Vec::new();
    if begin {
        calls.push("register_with_probe");
    } else if !receipts {
        calls.push("register");
    }
    if receipts {
        calls.push(if begin { "capture" } else { "verify" });
    }
    calls.extend(["start", "coverage"]);
    if begin || retry {
        calls.push("nudge");
    }
    if !begin {
        calls.push("wait_uncovered_overlay");
    }
    calls
}

pub(crate) fn publisher_steps() -> Value {
    let mut actions = json!({});
    for step in [
        None,
        Some(Step::Wait { wait_ms: 1 }),
        Some(Step::Retry { wait_ms: 1 }),
    ] {
        let begin = step.is_none();
        let retry = matches!(step, Some(Step::Retry { .. }));
        let frame = step.map_or_else(|| json!({"action": BEGIN}), |s| json!(s));
        actions[frame["action"].as_str().unwrap()] = json!({
            "fields": frame.as_object().unwrap().keys().collect::<Vec<_>>(),
            "legacy": publisher_program(begin, retry, false),
            "registered": publisher_program(begin, retry, true),
        });
    }
    json!({
        "protocol": crate::daemon_edge::workspace_library_protocol(),
        "failure": {
            "max_streak": MAX_FAILURE_STREAK,
            "max_error_chars": MAX_ERROR_LENGTH,
            "invalid": {"refusal": null, "observation": "native_workspace_publication_error"}
        },
        // A lost driver reply can follow registration. Recover only by
        // reading an existing binding, never by replaying an observation.
        "driver": {
            "feature": DRIVER_FEATURE, "command": [DRIVER_COMMAND, "--stdio"],
            "max_frame": MAX_FRAME, "reply_limit": MAX_FRAME, "helper_probe_ms": 50,
            "result": "outcome", "ack": "acknowledged",
            "start": ["remaining_ms", "binding_required"],
            "begin": {"action": BEGIN}, "confirm": {"action": CONFIRM},
            "fields": ["workspace_preparation", "workspace_convergence", "workspace_registration"],
            "facts": ["workspace_preparation", "direct_lane_proof"],
            "terminal": ["acknowledged", "refused", "ready", "unavailable"],
            "binding": {
                "probe_ms": 150, "backoff": false, "initial": [false, true],
                "result": {"acknowledged":"acknowledged","refused":"refused","ready":"recover","unavailable":"recover"}
            },
            "observe": {
                "probe_ms": 50, "backoff": true, "initial": [false, false],
                "result": {"acknowledged":"refused","refused":"refused","ready":"ready","unavailable":"refused"}
            },
            "recovered": ["refused", "acknowledged"]
        },
        "max_wait_ms": MAX_PUBLICATION_WAIT.as_millis(),
        "actions": actions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wait_is_refused_only_below_the_shortest_wait() {
        let facts = Preparation {
            acknowledged: false,
            covered_by_ack: false,
            overlay_pending: true,
        };
        let progress = Convergence {
            closed: false,
            can_wait: true,
            can_nudge: true,
            last_error: None,
            resident_failure_streak: 0,
            remaining_ms: 0,
        };
        let step = |remaining| select(&facts, &progress, remaining, false, true);
        assert!(matches!(
            step(MIN_PUBLICATION_WAIT),
            Step::Retry { wait_ms: 1 }
        ));
        assert!(matches!(
            step(MIN_PUBLICATION_WAIT - Duration::from_nanos(1)),
            Step::Refuse
        ));
    }

    #[test]
    fn only_legacy_retries_register_before_waiting() {
        let steps = publisher_steps();
        for action in ["retry", "wait"] {
            assert_eq!(steps["actions"][action]["legacy"][0], "register");
            assert_eq!(steps["actions"][action]["registered"][0], "verify");
        }
    }

    #[test]
    fn driver_cannot_confirm_a_missing_or_invalid_registration() {
        for receipt in [
            Value::Null,
            json!({"publisher": "invalid", "workspace": "/project"}),
        ] {
            let mut input = Vec::new();
            writeln!(
                input,
                "{}",
                json!({"remaining_ms": 5000, "binding_required": true})
            )
            .unwrap();
            writeln!(
                input,
                "{}",
                json!({
                    "workspace_registration": {"receipt": receipt},
                    "workspace_preparation": {
                        "acknowledged": true, "covered_by_ack": true, "overlay_pending": false
                    },
                    "workspace_convergence": {
                        "closed": false, "can_wait": true, "can_nudge": true,
                        "resident_failure_streak": 0, "remaining_ms": 5000
                    }
                })
            )
            .unwrap();
            let mut output = Vec::new();
            let result = run_driver(input.as_slice(), &mut output);
            assert!(!String::from_utf8(output).unwrap().contains("confirm"));
            assert_eq!(result.is_ok(), receipt.is_null());
        }
    }

    #[test]
    fn driver_frames_are_bounded_utf8() {
        let too_large = json!({"workspace": "a".repeat(MAX_FRAME as usize)});
        assert!(write_frame(&mut Vec::new(), &too_large).is_err());
        let mut line = serde_json::to_vec(&too_large).unwrap();
        line.push(b'\n');
        assert!(read_frame::<Value>(&mut line.as_slice()).is_err());
        let bad_utf8 = [b'"', 0xff, b'"', b'\n'];
        assert!(read_frame::<Value>(&mut bad_utf8.as_slice()).is_err());
        let too_long = RegistrationReceipt {
            publisher: "a".repeat(32),
            workspace: "a".repeat(guard_policy_snapshot::DIRECT_LANE_MAX_PATH_BYTES + 1),
        };
        assert!(!too_long.valid());
    }

    #[test]
    fn driver_slices_waits_and_recovers_a_stale_workspace_registration() {
        let mut input = Vec::new();
        writeln!(
            input,
            "{}",
            json!({"remaining_ms": 25000, "binding_required": true})
        )
        .unwrap();
        let registration = |publisher: &str, component: &str| json!({"receipt": {"publisher": publisher.repeat(32), "workspace": format!("/{}", vec![component; 16].join("/"))}});
        let first = registration("a", &"a".repeat(255));
        let second = registration("b", &"文".repeat(84));
        let mut observation = json!({
            "workspace_preparation": {
                "acknowledged": false, "covered_by_ack": false, "overlay_pending": true
            },
            "workspace_convergence": {
                "closed": false, "can_wait": true, "can_nudge": true, "last_error": null,
                "resident_failure_streak": 0, "remaining_ms": 5000
            },
            "workspace_registration": first,
        });
        writeln!(input, "{observation}").unwrap();
        // The replacement publisher can already have an ACK. Its receipt
        // cannot confirm a wait issued against the previous publisher.
        observation["workspace_preparation"]["acknowledged"] = json!(true);
        observation["workspace_preparation"]["overlay_pending"] = json!(false);
        observation["workspace_registration"] = second.clone();
        writeln!(input, "{observation}").unwrap();
        observation["workspace_preparation"]["acknowledged"] = json!(false);
        observation["workspace_preparation"]["overlay_pending"] = json!(true);
        writeln!(input, "{observation}\n{observation}").unwrap();
        observation["workspace_preparation"]["acknowledged"] = json!(true);
        observation["workspace_preparation"]["overlay_pending"] = json!(false);
        writeln!(input, "{observation}\n{}", json!({"acknowledged": false})).unwrap();
        writeln!(input, "{observation}\n{}", json!({"acknowledged": true})).unwrap();

        let mut output = Vec::new();
        run_driver(input.as_slice(), &mut output).unwrap();
        let frames: Vec<Value> = output
            .split(|byte| *byte == b'\n')
            .filter(|frame| !frame.is_empty())
            .map(|frame| serde_json::from_slice(frame).unwrap())
            .collect();
        assert_eq!(
            frames,
            [
                json!({"action": "begin"}),
                json!({"action": "wait", "wait_ms": 500, "workspace_registration": first}),
                json!({"action": "begin"}),
                json!({"action": "wait", "wait_ms": 500, "workspace_registration": second}),
                json!({"action": "retry", "wait_ms": 500, "workspace_registration": second}),
                json!({"action": "confirm"}),
                json!({"action": "retry", "wait_ms": 500, "workspace_registration": second}),
                json!({"action": "confirm"}),
                json!({"outcome": "acknowledged"}),
            ]
        );
    }
}
