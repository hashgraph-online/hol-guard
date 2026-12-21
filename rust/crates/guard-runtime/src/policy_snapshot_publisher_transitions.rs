//! Compile the publisher's finite transitions once. A hook can sample the
//! current ACK, pending set and watcher atomically without a process call
//! under the barrier. No path, deadline or observation is cached here.

use serde_json::{json, Value};

pub(crate) const FEATURE: &str = "native-policy-publisher-transitions-v1";
pub(crate) const COMMAND: &str = "policy-publisher-transitions";
const SCHEMA: &str = "guard-policy-publisher-transitions.v1";

fn tick([acked, renewal_due, requested, retry_ready]: [bool; 4]) -> &'static str {
    if acked && renewal_due {
        "renew"
    } else if (!acked || requested) && retry_ready {
        "publish"
    } else {
        "wait"
    }
}

fn wake(
    [acked, retry_before_poll, renewal_before_poll, renewal_before_retry]: [bool; 4],
) -> &'static str {
    if acked && renewal_before_poll && (!retry_before_poll || renewal_before_retry) {
        "renewal"
    } else if retry_before_poll {
        "retry"
    } else {
        "poll"
    }
}

fn registration([snapshot_allowed, acknowledged, settled_ancestor]: [bool; 3]) -> &'static str {
    if (snapshot_allowed && acknowledged) || settled_ancestor {
        "reuse"
    } else {
        "publish"
    }
}

fn cache([monitored, sampled, absent]: [bool; 3]) -> &'static str {
    if monitored && sampled && absent {
        "retain"
    } else {
        "invalidate"
    }
}

fn monitor([retainable, replaceable, same_sample, absent]: [bool; 4]) -> &'static str {
    if retainable && replaceable && same_sample && absent {
        "monitor"
    } else {
        "skip"
    }
}

fn table<const N: usize>(decide: fn([bool; N]) -> &'static str) -> Vec<Value> {
    (0..(1usize << N))
        .map(|index| {
            let facts = std::array::from_fn(|bit| index & (1 << bit) != 0);
            json!([facts.as_slice(), decide(facts)])
        })
        .collect()
}

const WORKSPACE_SCHEMA: &str = "guard-workspace-publication.v1";

// Registration probes run outside the barrier. Recheck membership after the
// probe so concurrent registration cannot duplicate or undo a publication.
fn register([tracked, deferred, publish]: [bool; 3]) -> &'static str {
    match (tracked, deferred, publish) {
        (true, true, true) => "promote",
        (true, _, _) => "unchanged",
        (false, _, true) => "queue",
        (false, _, false) => "defer",
    }
}

fn probe([tracked, deferred, acked, settled]: [bool; 4]) -> &'static str {
    if tracked && !deferred {
        "unchanged"
    } else if acked || settled {
        "scan"
    } else {
        "register"
    }
}

fn promote([deferred, closed]: [bool; 2]) -> &'static str {
    if deferred && !closed {
        "queue"
    } else {
        "unchanged"
    }
}

// Project separately to keep the digest of the original v1 program stable
// for installed publishers that still negotiate it with this resident.
fn workspace_program() -> Value {
    json!({
        "schema": WORKSPACE_SCHEMA,
        "probe": table(probe),
        "register": table(register),
        "promote": table(promote)
    })
}

pub(crate) fn compile(bytes: &[u8]) -> Result<Value, String> {
    let request = crate::strict_json_value(bytes)?;
    if request == json!({"schema": WORKSPACE_SCHEMA}) {
        return Ok(workspace_program());
    }
    if request != json!({"schema":SCHEMA}) {
        return Err("native_policy_publisher_transitions_invalid".into());
    }
    Ok(json!({
        "schema": SCHEMA,
        "tick": table(tick),
        "wake": table(wake),
        "registration": table(registration),
        "cache": table(cache),
        "monitor": table(monitor),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packaged_registration_rechecks_membership_after_a_probe() {
        let packaged: Value = serde_json::from_str(include_str!(
            "../../../../src/codex_plugin_scanner/guard/contracts/workspace-publication.v1.json"
        ))
        .unwrap();
        let request = br#"{"schema":"guard-workspace-publication.v1"}"#;
        assert_eq!(compile(request).unwrap(), packaged);
        assert_eq!(probe([false, false, true, false]), "scan");
        assert_eq!(register([true, false, true]), "unchanged");
        assert_eq!(register([true, true, false]), "unchanged");
        assert_eq!(register([true, true, true]), "promote");
        assert_eq!(promote([true, true]), "unchanged");
        assert_eq!(promote([true, false]), "queue");
        assert!(compile(br#"{"schema":"guard-workspace-publication.v1","tracked":true}"#).is_err());
    }

    #[test]
    fn wake_uses_earliest_eligible_timer() {
        for acked in [false, true] {
            for retry in [0, 1, 2, 3, usize::MAX] {
                for renewal in [0, 1, 2, 3, usize::MAX] {
                    let poll = 2;
                    let timer = wake([acked, retry < poll, renewal < poll, renewal < retry]);
                    let delay = match timer {
                        "retry" => retry,
                        "renewal" if acked => renewal,
                        "poll" => poll,
                        _ => panic!("ineligible wake timer"),
                    };
                    let expected = if acked {
                        poll.min(retry).min(renewal)
                    } else {
                        poll.min(retry)
                    };
                    assert_eq!(delay, expected);
                }
            }
        }
    }

    #[test]
    fn renewal_supersedes_backoff_but_an_unacknowledged_retry_waits() {
        assert_eq!(tick([true, true, false, false]), "renew");
        assert_eq!(tick([false, true, true, false]), "wait");
        assert_eq!(tick([false, false, false, true]), "publish");
        assert_eq!(tick([true, false, false, true]), "wait");
        assert_eq!(tick([true, false, true, true]), "publish");
    }

    #[test]
    fn only_live_bases_and_unchanged_samples_can_cover_a_workspace() {
        assert_eq!(registration([false, true, false]), "publish");
        assert_eq!(registration([true, false, false]), "publish");
        assert_eq!(registration([false, false, true]), "reuse");
        assert_eq!(registration([true, true, false]), "reuse");
        assert_eq!(cache([false, false, false]), "invalidate");
        assert_eq!(cache([false, true, true]), "invalidate");
        assert_eq!(cache([true, false, true]), "invalidate");
        assert_eq!(cache([true, true, false]), "invalidate");
        assert_eq!(cache([true, true, true]), "retain");
        assert_eq!(monitor([true; 4]), "monitor");
        for bit in 0..4 {
            let mut facts = [true; 4];
            facts[bit] = false;
            assert_eq!(monitor(facts), "skip");
        }
    }

    #[test]
    fn transitions_are_complete_and_do_not_accept_caller_policy() {
        let result = compile(&serde_json::to_vec(&json!({"schema":SCHEMA})).unwrap()).unwrap();
        for (key, size) in [
            ("tick", 16),
            ("wake", 16),
            ("registration", 8),
            ("cache", 8),
            ("monitor", 16),
        ] {
            assert_eq!(result[key].as_array().unwrap().len(), size);
        }
        assert!(
            compile(br#"{"schema":"guard-policy-publisher-transitions.v1","acked":true}"#).is_err()
        );
    }
}
