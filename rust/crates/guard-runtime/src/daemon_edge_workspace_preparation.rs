//! Interpret the policy publisher's observations at the cold readiness edge.

use serde::Deserialize;
use serde_json::{Map, Value};

pub(super) const VERSION: u64 = 1;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preparation {
    acknowledged: bool,
    covered_by_ack: bool,
    overlay_pending: bool,
}

pub(super) fn ready(reply: &Map<String, Value>) -> bool {
    let Some(facts) = reply.get("workspace_preparation") else {
        // Previous library children publish their own fenced readiness result.
        return reply.get("prepared") == Some(&Value::Bool(true));
    };
    Preparation::deserialize(facts)
        .is_ok_and(|facts| facts.acknowledged && (facts.covered_by_ack || !facts.overlay_pending))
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
}
