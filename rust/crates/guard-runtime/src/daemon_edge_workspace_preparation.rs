//! Converge workspace publication for readiness probes and hook admission.

use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Map, Value};

pub(super) const VERSION: u64 = 2;
const NUDGE_INTERVAL: Duration = Duration::from_millis(500);
const MAX_PUBLICATION_WAIT: Duration = Duration::from_secs(25);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preparation {
    acknowledged: bool,
    covered_by_ack: bool,
    overlay_pending: bool,
}

impl Preparation {
    fn ready(&self) -> bool {
        self.acknowledged && (self.covered_by_ack || !self.overlay_pending)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Convergence {
    closed: bool,
    can_wait: bool,
    can_nudge: bool,
    last_error: Option<String>,
    resident_failure_streak: u64,
    remaining_ms: u64,
}

pub(super) fn ready(reply: &Map<String, Value>) -> bool {
    let Some(facts) = reply.get("workspace_preparation") else {
        // Previous library children publish their own fenced readiness result.
        return reply.get("prepared") == Some(&Value::Bool(true));
    };
    Preparation::deserialize(facts).is_ok_and(|facts| facts.ready())
}

/// Drive a cold workspace publication using small observations from the
/// worker. A previous worker handles the whole wait in its first reply.
pub(super) fn converge(
    deadline: Instant,
    mut call: impl FnMut(Value, Duration) -> Option<Map<String, Value>>,
) -> bool {
    let first_budget = deadline.saturating_duration_since(Instant::now());
    if first_budget.is_zero() {
        return false;
    }
    let Some(reply) = call(json!({"action": "begin"}), first_budget) else {
        return false;
    };
    match drive(deadline, reply, false, call) {
        Outcome::Ready => true,
        Outcome::Legacy(reply) => Instant::now() < deadline && ready(&reply),
        Outcome::Refused(_) | Outcome::Unanswered => false,
    }
}

/// Prepare a hook inside its admission slot. The caller keeps the usual
/// reply grace for library transport. A terminal observation is rendered here.
pub(super) fn prepare_hook(
    deadline: Instant,
    mut call: impl FnMut(Value, Duration) -> Option<Map<String, Value>>,
) -> Option<HookPreparation> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    let reply = call(json!({"action": "begin"}), remaining)?;
    match drive(deadline, reply, true, &mut call) {
        Outcome::Ready => Some(HookPreparation::observed()),
        Outcome::Legacy(reply) => Some(HookPreparation {
            reply,
            observed_workspace_policy: false,
        }),
        Outcome::Refused(progress) => Some(HookPreparation::refused(progress)),
        Outcome::Unanswered => None,
    }
}

pub(super) struct HookPreparation {
    pub(super) reply: Map<String, Value>,
    pub(super) observed_workspace_policy: bool,
}

impl HookPreparation {
    pub(super) fn observed() -> Self {
        Self {
            reply: Map::new(),
            observed_workspace_policy: true,
        }
    }

    fn refused(progress: Convergence) -> Self {
        let last_error = progress
            .last_error
            .filter(|error| error.chars().take(129).count() <= 128);
        Self {
            reply: Map::from_iter([(
                "fail_safe".to_owned(),
                json!({
                    "reason": "HOL Guard could not prepare the native policy safely. This is usually temporary. Retry this action.",
                    "reason_code": "native_policy_not_ready",
                    "policy_failure": {
                        "last_error": last_error,
                        "resident_failure_streak": progress.resident_failure_streak.min(1_000_000),
                    },
                }),
            )]),
            observed_workspace_policy: false,
        }
    }
}

enum Outcome {
    Ready,
    Legacy(Map<String, Value>),
    Refused(Convergence),
    Unanswered,
}

fn drive(
    deadline: Instant,
    mut reply: Map<String, Value>,
    allow_late_ready: bool,
    mut call: impl FnMut(Value, Duration) -> Option<Map<String, Value>>,
) -> Outcome {
    let Some(progress) = reply.get("workspace_convergence") else {
        return Outcome::Legacy(reply);
    };
    let Ok(mut progress) = Convergence::deserialize(progress) else {
        return Outcome::Unanswered;
    };
    let deadline = deadline.min(
        Instant::now() + Duration::from_millis(progress.remaining_ms).min(MAX_PUBLICATION_WAIT),
    );
    let mut action = "wait";
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let Some(facts) = reply
            .get("workspace_preparation")
            .and_then(|facts| Preparation::deserialize(facts).ok())
        else {
            return Outcome::Unanswered;
        };
        if progress.closed {
            return Outcome::Refused(progress);
        }
        if facts.ready() && (allow_late_ready || !remaining.is_zero()) {
            return Outcome::Ready;
        }
        if remaining.is_zero()
            || !progress.can_wait
            || !crate::hook_policy_admission_op::waits_for_ack(
                progress
                    .last_error
                    .as_deref()
                    .filter(|error| !error.trim().is_empty()),
                progress.resident_failure_streak,
            )
        {
            return Outcome::Refused(progress);
        }
        let wait = if progress.can_nudge {
            remaining.min(NUDGE_INTERVAL)
        } else {
            remaining
        };
        if wait.as_millis() == 0 {
            return Outcome::Refused(progress);
        }
        let Some(next) = call(
            json!({
                "action": action,
                "wait_ms": u64::try_from(wait.as_millis()).unwrap_or_default(),
            }),
            remaining,
        ) else {
            return Outcome::Unanswered;
        };
        let Some(next_progress) = next
            .get("workspace_convergence")
            .and_then(|value| Convergence::deserialize(value).ok())
        else {
            return Outcome::Unanswered;
        };
        reply = next;
        progress = next_progress;
        action = "retry";
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_snapshot_covers_only_settled_workspaces_and_proven_fileless_overlays() {
        for (acknowledged, covered, pending, expected) in [
            (true, false, false, true),
            (true, true, true, true),
            (true, false, true, false),
            (false, true, false, false),
        ] {
            let reply = json!({ "workspace_preparation": {
                "acknowledged": acknowledged,
                "covered_by_ack": covered,
                "overlay_pending": pending,
            } });
            assert_eq!(ready(reply.as_object().unwrap()), expected);
        }
    }

    #[test]
    fn previous_library_replies_work_and_invalid_facts_fail_closed() {
        assert!(ready(json!({"prepared": true}).as_object().unwrap()));
        assert!(!ready(json!({"prepared": false}).as_object().unwrap()));
        for facts in [
            Value::Null,
            json!({"acknowledged": true, "covered_by_ack": true}),
            json!({"acknowledged": true, "covered_by_ack": true, "overlay_pending": "false"}),
        ] {
            let reply = json!({"prepared": true, "workspace_preparation": facts});
            assert!(!ready(reply.as_object().unwrap()));
        }
    }

    fn observation(
        acknowledged: bool,
        pending: bool,
        error: Option<&str>,
        streak: u64,
    ) -> Map<String, Value> {
        json!({
            "workspace_preparation": {
                "acknowledged": acknowledged,
                "covered_by_ack": false,
                "overlay_pending": pending,
            },
            "workspace_convergence": {
                "closed": false,
                "can_wait": true,
                "can_nudge": true,
                "last_error": error,
                "resident_failure_streak": streak,
                "remaining_ms": 1_500,
            },
        })
        .as_object()
        .unwrap()
        .clone()
    }

    #[test]
    fn the_daemon_waits_then_nudges_until_the_overlay_is_acknowledged() {
        let mut replies = [
            observation(true, true, None, 0),
            observation(
                true,
                true,
                Some("native_policy_snapshot_resident_changed"),
                1,
            ),
            observation(true, false, None, 0),
        ]
        .into_iter();
        let mut steps = Vec::new();
        assert!(converge(
            Instant::now() + Duration::from_secs(3),
            |step, _| {
                steps.push(step);
                replies.next()
            }
        ));
        assert_eq!(steps[0], json!({"action":"begin"}));
        assert_eq!(steps[1], json!({"action":"wait","wait_ms":500}));
        assert_eq!(steps[2], json!({"action":"retry","wait_ms":500}));
        assert_eq!(steps.len(), 3);
    }

    #[test]
    fn hooks_preserve_the_previous_workers_prepared_and_refused_envelopes() {
        for reply in [
            Map::new(),
            json!({"fail_safe":{"reason_code":"native_policy_not_ready"}})
                .as_object()
                .unwrap()
                .clone(),
        ] {
            let mut calls = 0;
            let result = prepare_hook(Instant::now(), |action, _| {
                calls += 1;
                assert_eq!(action, json!({"action":"begin"}));
                Some(reply.clone())
            });
            let result = result.unwrap();
            assert_eq!(result.reply, reply);
            assert!(!result.observed_workspace_policy);
            assert_eq!(calls, 1);
        }
    }

    #[test]
    fn hooks_return_ready_or_render_the_terminal_observation_without_another_call() {
        let refusal = json!({"fail_safe":{
            "reason":"HOL Guard could not prepare the native policy safely. This is usually temporary. Retry this action.",
            "reason_code":"native_policy_not_ready",
            "policy_failure":{"last_error":"native_client_timed_out","resident_failure_streak":4},
        }})
        .as_object()
        .unwrap()
        .clone();
        for (last_observation, expected) in [
            (observation(true, false, None, 0), Map::new()),
            (
                observation(false, true, Some("native_client_timed_out"), 4),
                refusal.clone(),
            ),
        ] {
            let refused = !expected.is_empty();
            let mut replies = [observation(false, true, None, 0), last_observation].into_iter();
            let mut steps = Vec::new();
            let result = prepare_hook(Instant::now() + Duration::from_secs(2), |action, _| {
                steps.push(action);
                replies.next()
            });
            let result = result.unwrap();
            assert_eq!(result.reply, expected);
            assert_eq!(result.observed_workspace_policy, !refused);
            assert_eq!(steps[0], json!({"action":"begin"}));
            assert_eq!(steps[1], json!({"action":"wait","wait_ms":500}));
            assert_eq!(steps.len(), 2);
        }
    }

    #[test]
    fn an_expired_modern_hook_observation_cannot_become_a_legacy_success() {
        let mut calls = 0;
        let result = prepare_hook(Instant::now(), |action, _| {
            calls += 1;
            match action["action"].as_str() {
                Some("begin") => Some(Map::from_iter([(
                    "workspace_convergence".into(),
                    Value::Null,
                )])),
                _ => panic!("unexpected policy preparation action"),
            }
        });
        assert!(result.is_none());
        assert_eq!(calls, 1);
    }

    #[test]
    fn a_hook_can_use_readiness_delivered_during_its_transport_grace() {
        let mut calls = 0;
        let result = prepare_hook(Instant::now(), |action, _| {
            calls += 1;
            assert_eq!(action, json!({"action":"begin"}));
            Some(observation(true, false, None, 0))
        });
        let result = result.unwrap();
        assert!(result.reply.is_empty());
        assert!(result.observed_workspace_policy);
        assert_eq!(calls, 1);
    }

    #[test]
    fn a_terminal_publication_error_stops_without_another_nudge() {
        let mut replies = [
            observation(false, true, None, 0),
            observation(false, true, Some("native_client_timed_out"), 4),
        ]
        .into_iter();
        let mut steps = Vec::new();
        assert!(!converge(
            Instant::now() + Duration::from_secs(3),
            |step, _| {
                steps.push(step);
                replies.next()
            }
        ));
        assert_eq!(steps.len(), 2);
    }

    #[test]
    fn previous_and_already_ready_workers_need_only_one_call() {
        let previous = json!({"prepared":true}).as_object().unwrap().clone();
        for reply in [previous, observation(true, false, None, 0)] {
            assert!(converge(
                Instant::now() + Duration::from_secs(3),
                |step, _| {
                    assert_eq!(step, json!({"action":"begin"}));
                    Some(reply.clone())
                }
            ));
        }
        assert!(!converge(Instant::now(), |_, _| panic!(
            "expired request called the worker"
        )));
    }
}
