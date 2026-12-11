//! Interpret the policy publisher's observations at the cold readiness edge.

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
    let Some(mut reply) = call(json!({"action": "begin"}), first_budget) else {
        return false;
    };
    let Some(progress) = reply.get("workspace_convergence") else {
        return Instant::now() < deadline && ready(&reply);
    };
    let Ok(mut progress) = Convergence::deserialize(progress) else {
        return false;
    };
    let deadline = deadline.min(
        Instant::now() + Duration::from_millis(progress.remaining_ms).min(MAX_PUBLICATION_WAIT),
    );
    let mut action = "wait";
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || progress.closed {
            return false;
        }
        let Some(facts) = reply
            .get("workspace_preparation")
            .and_then(|facts| Preparation::deserialize(facts).ok())
        else {
            return false;
        };
        if facts.ready() {
            return true;
        }
        if !progress.can_wait
            || !crate::hook_policy_admission_op::waits_for_ack(
                progress
                    .last_error
                    .as_deref()
                    .filter(|error| !error.trim().is_empty()),
                progress.resident_failure_streak,
            )
        {
            return false;
        }
        let wait = if progress.can_nudge {
            remaining.min(NUDGE_INTERVAL)
        } else {
            remaining
        };
        if wait.as_millis() == 0 {
            return false;
        }
        let Some(next) = call(
            json!({
                "action": action,
                "wait_ms": u64::try_from(wait.as_millis()).unwrap_or_default(),
            }),
            remaining,
        ) else {
            return false;
        };
        let Some(next_progress) = next
            .get("workspace_convergence")
            .and_then(|value| Convergence::deserialize(value).ok())
        else {
            return false;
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
