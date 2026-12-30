//! Ordered writer calls for an edge. Project once, before any deadline.
//! Only local capability and envelope checks can advance to another route.
//! The final route may contain two writes. Never replay a submitted item.

use crate::edge_receipt::POST_TOOL_EVIDENCE_ACK_FEATURE as ACK;
use crate::hook_evidence_writer_op::{
    ACTIVITY_RESPONSE_FIELDS, HOOK_EDGE_EVIDENCE_FEATURE as EDGE,
    HOOK_EVIDENCE_FINAL_PRE_TOOL_FEATURE as FINAL, HOOK_EVIDENCE_POST_TOOL_FEATURE as POST,
    HOOK_EVIDENCE_PRE_TOOL_FEATURE as PRE, HOOK_EVIDENCE_WRITER_FEATURE as WRITER,
    HOOK_POST_TOOL_DISCOVERY_HANDOFF_FEATURE as RESUME,
    HOOK_POST_TOOL_EDGE_EVIDENCE_FEATURE as PAIR, HOOK_POST_TOOL_EDGE_EVIDENCE_V2_FEATURE as V2,
    HOOK_POST_TOOL_SINGLE_EVIDENCE_ROUTE_FEATURE as SINGLE, SUBMIT_ACTIVITY, SUBMIT_EDGE,
    SUBMIT_POST_EDGE,
};
use serde_json::{json, Value};

const ACTIVITY: [&str; 2] = ["post_ack", "post"];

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
        steps.extend(ACTIVITY);
    }
    steps
}

fn rows(plan: impl Fn(bool, bool, bool) -> Vec<&'static str>) -> Vec<Value> {
    (0..8)
        .map(|index| {
            let [a, b, c] = [index & 4 != 0, index & 2 != 0, index & 1 != 0];
            json!([[a, b, c], plan(a, b, c)])
        })
        .collect()
}

fn transport() -> Value {
    use crate::hook_evidence_writer_op::{
        HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA, HOOK_EVIDENCE_WRITER_RESULT_SCHEMA,
    };

    // Only local refusals can advance to an older route. The single route
    // negotiates its own feature before assignment, even on old residents.
    let mut routes = serde_json::Map::new();
    for feature in [
        WRITER, EDGE, PRE, FINAL, POST, ACK, RESUME, PAIR, V2, SINGLE,
    ] {
        let operation = match feature {
            ACK => "hook_post_tool_evidence",
            RESUME => "hook_post_tool_resume",
            SINGLE => "hook_post_tool_single_evidence",
            _ => "hook_evidence_writer",
        };
        let missing = match feature {
            ACK | RESUME | PAIR | V2 => Some("post_tool_edge"),
            PRE => Some("pre_tool"),
            FINAL => Some("final_pre_tool"),
            POST => Some("post_tool"),
            EDGE => Some("hook_edge_evidence"),
            _ => None,
        };
        let refusal =
            missing.map(|kind| format!("resident_evidence_client_{kind}_feature_missing"));
        let bounded = matches!(feature, ACK | RESUME | SINGLE | PAIR | V2);
        routes.insert(feature.into(), json!([operation, bounded, refusal]));
    }
    json!({
        "request": HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA,
        "result": HOOK_EVIDENCE_WRITER_RESULT_SCHEMA,
        "max_bytes": crate::hook_evidence_writer_op::MAX_REQUEST_BYTES,
        "timeout_ms": 5000,
        "stop_slack_ms": 5000,
        "contained": crate::hook_evidence_writer_op::contained_failure::client_contract(),
        "unreachable": crate::hook_evidence_writer_op::unreachable_health(),
        "routes": routes,
    })
}

// An edge keeps a recorded receipt as a link. Only the outstanding receipt
// belongs in a split submission. After a split never include it in the activity.
fn frames() -> Value {
    let combined = json!([SUBMIT_ACTIVITY, ["activity", "receipt"]]);
    let activity = json!([SUBMIT_ACTIVITY, ["activity"]]);
    json!({
        "edge": [SUBMIT_EDGE, ["edge"]],
        "receipt": ["submit_native_decision_receipt", ["receipt"]],
        "pre": ["submit_pre_tool_activity", ["activity"]],
        "final": ["submit_final_pre_tool_activity", ["receipt", "activity"]],
        "ack": combined, "single": combined, "pair": combined, "v2": combined,
        "resume": combined,
        "remaining": ["submit_remaining_post_tool_activity", ["activity", "receipt"]],
        "post_ack": activity, "post": activity
    })
}

fn recovery_plan() -> Value {
    use crate::hook_evidence_writer_op::{resident_owns_recovery, RECOVERY_OWNER};
    crate::resident_hook_handoff::project_routes(
        &[
            ("$identified", json!([true])),
            ("recovery_owner", json!([RECOVERY_OWNER])),
            ("$keyed", json!([true])),
        ],
        &mut json!({}),
        |facts| {
            if facts["$identified"] != true {
                "retain"
            } else if resident_owns_recovery(&facts["recovery_owner"], facts["$keyed"] == true) {
                "delegate"
            } else {
                "recover"
            }
        },
    )
}

// The daemon reads the fields-v1 prefix without decoding a large tool payload.
// Preserve its order. A pre-tool receipt is also the link for a pending
// activity, whereas the post-tool writer must see only outstanding values.
fn worker_fields() -> Value {
    json!({
        "activity": {
            "order": ["harness", "payload", "response", "settled"],
            "clear_if": {},
            "omit_false": []
        },
        "linked_activity": {
            "order": ["harness", "payload", "response", "settled", "receipt_id"],
            "links": {"receipt_id": ["receipt", "decision_id"]},
            "clear_if": {},
            "omit_false": []
        },
        "edge": {
            "order": ["receipt", "receipt_recorded", "activity", "activity_recorded"],
            "clear_if": {},
            "omit_false": []
        },
        "split": {
            "order": ["receipt", "activity"],
            "clear_if": {"receipt": "receipt_recorded", "activity": "activity_recorded"},
            "omit_false": []
        },
        "pre": {
            "order": ["receipt_recorded", "activity_recorded", "activity", "receipt"],
            "clear_if": {"activity": "activity_recorded"},
            "omit_false": []
        },
        "post": {
            "order": ["payload", "receipt", "harness", "discovery_recorded"],
            "clear_if": {"payload": "activity_recorded", "receipt": "receipt_recorded"},
            "omit_false": ["discovery_recorded"]
        }
    })
}

// The resident advertises these independently during an upgrade. Resolve all
// combinations here, before the client can attempt the first write.
fn writer_profiles() -> Value {
    let mut profiles = Vec::new();
    for ack in [false, true] {
        for resume in [false, true] {
            for single in [false, true] {
                let mut steps = vec!["receipt", "pair"];
                if ack {
                    steps.extend([
                        "ack",
                        "post_ack",
                        if resume { "resume" } else { "remaining" },
                    ]);
                } else {
                    steps.push("post");
                }
                steps.push(if single { "single" } else { "v2" });
                let routes = rows(|receipt, activity, discovered| {
                    let mut route = post(receipt, activity, discovered);
                    route.retain(|step| steps.contains(step));
                    route
                });
                profiles.push(json!([[ack, resume, single], {
                    "post": routes,
                    "activity": [if ack { ACTIVITY[0] } else { ACTIVITY[1] }]
                }]));
            }
        }
    }
    json!({"flags": [ACK, RESUME, SINGLE], "rows": profiles})
}

pub(super) fn project() -> Value {
    json!({
        "library": crate::daemon_edge::evidence_protocol(),
        "post_event": "PostToolUse",
        "facts": {
            "pre": ["receipt", "activity", "settled"],
            "post": ["receipt", "payload", "discovery_recorded"],
            "worker_pre": ["receipt", "activity", "receipt_recorded"],
            "worker_post": ["receipt", "payload", "discovery_recorded"]
        },
        "worker_fields": worker_fields(),
        "recovery": recovery_plan(),
        "transport": transport(),
        // A recorded pre-tool receipt still links a pending activity. A
        // post-tool frame, by contrast, carries only outstanding values.
        "worker_pre": rows(|receipt, activity, recorded| {
            if activity || (receipt && !recorded) { vec!["pre"] } else { vec![] }
        }),
        "worker_post": rows(|receipt, activity, discovered| {
            let route = post(receipt, activity, discovered);
            if route.is_empty() {
                return vec![];
            }
            // Only a missing combined method permits split delivery.
            let mut steps = vec!["post"];
            for step in route {
                match step {
                    "receipt" => steps.push("receipt"),
                    "post" => steps.push("activity"),
                    _ => {}
                }
            }
            steps
        }),
        "dispatch": {"pre": SUBMIT_EDGE, "post": SUBMIT_POST_EDGE, "activity": SUBMIT_ACTIVITY},
        "frames": frames(),
        "pre": rows(pre),
        "post": rows(post),
        "response": ACTIVITY_RESPONSE_FIELDS,
        "features": {
            "edge": EDGE, "final": FINAL, "receipt": WRITER, "pre": PRE,
            "ack": ACK, "remaining": ACK, "resume": RESUME, "single": SINGLE,
            "v2": V2, "pair": PAIR, "post_ack": ACK, "post": POST
        },
        "profiles": writer_profiles(),
        "advance": {
            "queued": ["receipt"],
            "oversized": ["resume","remaining","ack","single","pair","v2"],
            "missing": {
                "resident_evidence_client_hook_edge_evidence_feature_missing": ["edge"],
                "resident_evidence_client_final_pre_tool_feature_missing": ["final"],
                "resident_evidence_client_post_tool_edge_feature_missing": ["pair","v2"]
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_writer_step_has_a_decodable_frame_and_transport() {
        use crate::hook_evidence_writer_op::HookEvidenceWriterActionV1;
        let plan = project();
        for phase in ["pre", "post"] {
            for row in plan[phase].as_array().unwrap() {
                let facts = &row[0];
                let activity = if phase == "pre" {
                    json!({"harness":"pi","payload":{},"response":{},"receipt_id":null,"settled":facts[2]})
                } else {
                    json!({"harness":"pi","payload":{},"event":"PostToolUse"})
                };
                let mut edge_activity = activity.clone();
                edge_activity.as_object_mut().unwrap().remove("receipt_id");
                let mut receipt = json!({});
                if facts[0] == true {
                    receipt["receipt"] = json!({});
                } else if phase == "pre" {
                    receipt["receipt"] = Value::Null;
                }
                let groups = json!({
                    "edge": {
                        "receipt": receipt["receipt"],
                        "receipt_recorded": false,
                        "activity": (facts[1] == true).then_some(edge_activity),
                        "activity_recorded": false
                    },
                    "receipt": receipt,
                    "activity": if facts[1] == true { activity } else { json!({}) }
                });
                for step in row[1].as_array().unwrap() {
                    let key = step.as_str().unwrap();
                    let feature = plan["features"][key].as_str().unwrap();
                    assert!(plan["transport"]["routes"][feature].is_array());
                    let frame = &plan["frames"][key];
                    let mut request = json!({"action":frame[0]});
                    for name in frame[1].as_array().unwrap() {
                        let group = &groups[name.as_str().unwrap()];
                        request
                            .as_object_mut()
                            .unwrap()
                            .extend(group.as_object().unwrap().clone());
                    }
                    let action: HookEvidenceWriterActionV1 =
                        serde_json::from_value(request.clone()).unwrap();
                    assert_eq!(serde_json::to_value(action).unwrap(), request, "{key}");
                }
            }
        }
    }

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
