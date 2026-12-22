//! Ordered writer calls for an edge. Project once, before any deadline.
//! Only local capability and envelope checks can advance to another route.
//! The final route may contain two writes. Never replay a submitted item.

use crate::edge_receipt::POST_TOOL_EVIDENCE_ACK_FEATURE as ACK;
use crate::hook_evidence_writer_op::{
    HOOK_EDGE_EVIDENCE_FEATURE as EDGE, HOOK_EVIDENCE_FINAL_PRE_TOOL_FEATURE as FINAL,
    HOOK_EVIDENCE_POST_TOOL_FEATURE as POST, HOOK_EVIDENCE_PRE_TOOL_FEATURE as PRE,
    HOOK_EVIDENCE_WRITER_FEATURE as WRITER, HOOK_POST_TOOL_DISCOVERY_HANDOFF_FEATURE as RESUME,
    HOOK_POST_TOOL_EDGE_EVIDENCE_FEATURE as PAIR, HOOK_POST_TOOL_EDGE_EVIDENCE_V2_FEATURE as V2,
    HOOK_POST_TOOL_SINGLE_EVIDENCE_ROUTE_FEATURE as SINGLE,
};
use serde_json::{json, Value};

fn pre(receipt: bool, activity: bool, settled: bool) -> Vec<&'static str> {
    if !receipt && !activity {
        return vec![];
    }
    let mut steps = vec!["edge"];
    if activity && settled {
        steps.push("final");
    }
    if receipt {
        steps.push("receipt");
    }
    if activity {
        steps.push("pre");
    }
    steps
}

fn post(receipt: bool, activity: bool, discovered: bool) -> Vec<&'static str> {
    if !receipt && !activity {
        return vec![];
    }
    if activity && discovered {
        // A legacy activity would repeat discovery. Even after a local size
        // refusal the only safe fallback is a still-outstanding receipt.
        let mut steps = vec!["resume", "remaining"];
        if receipt {
            steps.push("receipt");
        }
        return steps;
    }
    let mut steps = vec!["ack"];
    if receipt && activity {
        steps.push("pair");
    } else {
        steps.push("single");
        if receipt {
            steps.push("v2");
        }
    }
    if receipt {
        steps.push("receipt");
    }
    if activity {
        // Splitting the receipt does not downgrade the activity protocol.
        // If even the activity exceeds its own bound, stop before sending.
        steps.push("post_ack");
        steps.push("post");
    }
    steps
}

fn rows(plan: fn(bool, bool, bool) -> Vec<&'static str>) -> Vec<Value> {
    (0..8)
        .map(|index| {
            let [a, b, c] = [index & 4 != 0, index & 2 != 0, index & 1 != 0];
            json!([[a, b, c], plan(a, b, c)])
        })
        .collect()
}

pub(super) fn project() -> Value {
    json!({
        "pre": rows(pre),
        "post": rows(post),
        "response": ["policy_action", "prompted", "approval_reuse_status"],
        "features": {
            "edge": EDGE, "final": FINAL, "receipt": WRITER, "pre": PRE,
            "ack": ACK, "remaining": ACK, "resume": RESUME, "single": SINGLE,
            "v2": V2, "pair": PAIR, "post_ack": ACK, "post": POST
        },
        "requires": {"ack": [ACK], "resume": [ACK, RESUME], "remaining": [ACK], "single": [SINGLE], "post_ack": [ACK]},
        "excludes": {"remaining": [RESUME], "v2": [SINGLE], "post": [ACK]},
        "advance": ["receipt"],
        "bounded": ["resume","remaining","ack","single","pair","v2"],
        "optional": {
            "edge": "resident_evidence_client_hook_edge_evidence_feature_missing",
            "final": "resident_evidence_client_final_pre_tool_feature_missing",
            "pair": "resident_evidence_client_post_tool_edge_feature_missing",
            "v2": "resident_evidence_client_post_tool_edge_feature_missing"
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorded_discovery_cannot_reenter_an_activity_route() {
        assert_eq!(post(false, true, true), ["resume", "remaining"]);
        assert_eq!(post(true, true, true), ["resume", "remaining", "receipt"]);
        assert!(post(false, false, true).is_empty());
    }

    #[test]
    fn split_writes_are_ordered_and_never_follow_a_final_activity() {
        assert!(pre(false, false, false).is_empty());
        assert!(pre(false, false, true).is_empty());
        assert_eq!(pre(true, true, true), ["edge", "final", "receipt", "pre"]);
        assert_eq!(pre(false, true, false), ["edge", "pre"]);
        assert_eq!(pre(true, false, true), ["edge", "receipt"]);
        assert_eq!(
            post(true, true, false),
            ["ack", "pair", "receipt", "post_ack", "post"]
        );
        assert_eq!(post(true, false, true), ["ack", "single", "v2", "receipt"]);
    }
}
