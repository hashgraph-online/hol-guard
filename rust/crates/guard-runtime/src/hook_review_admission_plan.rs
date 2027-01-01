//! Select a witness transport after review. No request here contains a claim,
//! a tool argument, or a relay payload. Only the store can write a witness.

use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) const COMMAND: &str = "hook-review-admission-plan";
pub(crate) const FEATURE: &str = "native-hook-review-admission-plan-v1";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    harness: String,
    approval_reuse_status: Value,
    bridge: bool,
    direct: bool,
    legacy: bool,
    stage: Stage,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case", deny_unknown_fields)]
enum Stage {
    Pause {
        action: String,
        claim_saved_approval: bool,
        claimed: bool,
    },
    Worker {
        claim_saved_approval: bool,
    },
    Live {
        completed: Value,
        action: Value,
        handled: Value,
    },
}

impl Request {
    pub(crate) fn answer(&self) -> Value {
        json!({"ok": true, "routes": self.routes()})
    }

    fn routes(&self) -> Vec<&'static str> {
        let mut routes = Vec::new();
        if !crate::native_admitted_call::accepted(Some(&self.approval_reuse_status)) {
            return routes;
        }
        match &self.stage {
            Stage::Pause {
                action,
                claim_saved_approval,
                claimed,
            } => {
                // A live retry borrows its claim. Only the final settlement
                // may admit the call. Saved allowances on other harnesses
                // also wait for the worker to finish spending the claim.
                if (self.harness == "codex" && (!claim_saved_approval || *claimed))
                    || (action == "saved_decision" && *claimed)
                    || crate::hook_review_pause_effect_op::validate_store_method(
                        action,
                        crate::native_admitted_call::REVIEW_METHOD,
                    )
                    .is_err()
                {
                    return routes;
                }
                if self.bridge {
                    routes.push("pause");
                }
            }
            Stage::Worker {
                claim_saved_approval,
            } => {
                if !claim_saved_approval {
                    return routes;
                }
            }
            Stage::Live {
                completed,
                action,
                handled,
            } => {
                if self.harness != "codex"
                    || completed.as_bool() != Some(true)
                    || action != "allow"
                    || handled.as_bool() != Some(false)
                {
                    return routes;
                }
            }
        }
        if self.direct {
            routes.push("direct");
        }
        // A legacy write is eligible only after an explicit unknown-method
        // answer from every preferred transport. Never retry lost replies.
        if !routes.is_empty() && self.legacy {
            routes.push("legacy");
        }
        routes
    }
}

/// Return the ordered transports on the existing reply. Execution remains
/// deferred until the host has crossed its final policy fence.
pub(crate) fn final_routes(
    host: &Value,
    harness: &str,
    response: &Value,
    live: Option<&Value>,
) -> Value {
    let stage = match live {
        Some(result) => Stage::Live {
            completed: result["completed"].clone(),
            action: result["action"].clone(),
            handled: result
                .get("review_admission_handled")
                .cloned()
                .unwrap_or(json!(false)),
        },
        None => Stage::Worker {
            claim_saved_approval: host["claim"] == true,
        },
    };
    let request = Request {
        harness: harness.to_owned(),
        approval_reuse_status: response["approval_reuse_status"].clone(),
        bridge: false,
        direct: host["direct"] == true,
        legacy: host["legacy"] == true,
        stage,
    };
    json!(request.routes())
}

/// Only an explicit unknown-method reply permits another write. The host
/// retains the payload, relay launch and timestamp for the whole exchange.
pub(crate) fn record_pause(
    facts: &Value,
    action: &Value,
    selected: &Value,
    call: &mut impl FnMut(Value) -> Result<Value, String>,
) -> Result<(), String> {
    let unavailable = "native_hook_review_pause_unavailable";
    let request = Request {
        harness: facts["harness"].as_str().ok_or(unavailable)?.to_owned(),
        approval_reuse_status: selected["response"]["approval_reuse_status"].clone(),
        bridge: selected["bridge"] == true,
        direct: selected["direct"] == true,
        legacy: selected["legacy"] == true,
        stage: Stage::Pause {
            action: action.as_str().ok_or(unavailable)?.to_owned(),
            claim_saved_approval: facts["claim"].as_bool().ok_or(unavailable)?,
            claimed: facts["claimed"].as_bool().ok_or(unavailable)?,
        },
    };
    record_routes(
        &request.approval_reuse_status,
        &json!(request.routes()),
        |route| call(json!({"op":"record","route":route,"action":action})),
    )
}

fn next_write(status: &Value, first: bool, unknown: bool) -> &'static str {
    if crate::native_admitted_call::accepted(Some(status)) && (first || unknown) {
        "record"
    } else {
        "stop"
    }
}

/// Advance only on a definitive unsupported-method acknowledgement. A
/// missing, malformed or failed reply may already have committed a witness.
pub(crate) fn record_routes(
    status: &Value,
    routes: &Value,
    mut call: impl FnMut(&str) -> Result<Value, String>,
) -> Result<(), String> {
    let invalid = "native_hook_edge_invalid_response";
    let routes = routes.as_array().ok_or(invalid)?;
    let mut previous = 0;
    for route in routes {
        let order = match route.as_str() {
            Some("pause") => 1,
            Some("direct") => 2,
            Some("legacy") if previous != 0 => 3,
            _ => return Err(invalid.into()),
        };
        if order <= previous {
            return Err(invalid.into());
        }
        previous = order;
    }
    let mut unknown = false;
    for (index, route) in routes.iter().enumerate() {
        if next_write(status, index == 0, unknown) != "record" {
            break;
        }
        unknown = call(route.as_str().ok_or(invalid)?)?["unknown"] == true;
    }
    Ok(())
}

/// Compile the native planner for a worker that cannot afford a separate
/// resident call between final settlement and recording the witness.
pub(super) fn delivery_plan() -> Value {
    use crate::resident_hook_handoff::project_routes;

    fn select(edge: &Value) -> &'static str {
        let claim_saved_approval = edge["claim"] == true;
        let stage = match edge["stage"].as_str() {
            Some("live") => Stage::Live {
                completed: edge["completed"].clone(),
                action: edge["action"].clone(),
                handled: edge["handled"].clone(),
            },
            Some("worker") => Stage::Worker {
                claim_saved_approval,
            },
            _ => Stage::Pause {
                action: edge["action"].as_str().unwrap_or_default().to_owned(),
                claim_saved_approval,
                claimed: edge["claimed"] != false,
            },
        };
        Request {
            harness: edge["harness"].as_str().unwrap_or_default().to_owned(),
            approval_reuse_status: edge["status"].clone(),
            bridge: true,
            direct: true,
            legacy: true,
            stage,
        }
        .routes()
        .first()
        .copied()
        .unwrap_or("skip")
    }

    let accepted = ("status", json!(["accepted"]));
    let advance = project_routes(
        &[
            accepted.clone(),
            ("$first", json!([true])),
            ("$unknown", json!([true])),
        ],
        &mut json!({}),
        |edge| {
            next_write(
                &edge["status"],
                edge["$first"] == true,
                edge["$unknown"] == true,
            )
        },
    );
    let claim = ("claim", json!([true]));
    let host = ("harness", json!(["codex"]));
    let mut pause = json!({});
    for &action in crate::hook_review_pause_effect_op::ACTIONS {
        let tree = project_routes(
            &[
                accepted.clone(),
                host.clone(),
                claim.clone(),
                ("claimed", json!([false])),
            ],
            &mut json!({"stage":"pause", "action":action}),
            select,
        );
        if tree != "skip" {
            pause[action] = tree;
        }
    }
    let worker = project_routes(
        &[accepted.clone(), claim],
        &mut json!({"stage":"worker"}),
        select,
    );
    let live = project_routes(
        &[
            accepted,
            host,
            ("completed", json!([true])),
            ("action", json!(["allow"])),
            ("handled", json!([false])),
        ],
        &mut json!({"stage":"live"}),
        select,
    );
    let mut routes = json!({});
    for (name, stage) in [
        (
            "pause",
            Stage::Pause {
                action: "reuse".into(),
                claim_saved_approval: true,
                claimed: false,
            },
        ),
        (
            "direct",
            Stage::Worker {
                claim_saved_approval: true,
            },
        ),
    ] {
        let mut request = Request {
            harness: "codex".into(),
            approval_reuse_status: json!("accepted"),
            bridge: false,
            direct: false,
            legacy: false,
            stage,
        };
        routes[name] = json!((0..8)
            .map(|mask| {
                request.bridge = mask & 4 != 0;
                request.direct = mask & 2 != 0;
                request.legacy = mask & 1 != 0;
                request.routes()
            })
            .collect::<Vec<_>>());
    }
    // A borrowed pause can still be rejected by the worker. A previously
    // claimed retry reaches the final binding check before its spend.
    let relay = project_routes(
        &[
            ("home", json!([true])),
            ("claim", json!([true])),
            ("claimed", json!([true])),
        ],
        &mut json!({}),
        |edge| {
            if edge["home"] == true && (edge["claim"] == true || edge["claimed"] == true) {
                "launch"
            } else {
                "skip"
            }
        },
    );
    json!({
        "live": live, "worker": worker, "pause": pause, "routes": routes,
        "advance": advance, "relay": relay, "witness": crate::native_admitted_call::witness_fields()
    })
}

pub(crate) fn plan(bytes: &[u8]) -> Result<Value, String> {
    let request: Request = serde_json::from_slice(bytes)
        .map_err(|_| "native_hook_review_admission_invalid".to_owned())?;
    Ok(request.answer())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn routes(stage: Value) -> Value {
        let mut request = json!({
            "harness": "codex", "approval_reuse_status": "accepted",
            "bridge": true, "direct": true, "legacy": true,
        });
        let mut stage = stage;
        for (key, value) in request.as_object_mut().unwrap() {
            if let Some(change) = stage.as_object_mut().unwrap().remove(key) {
                *value = change;
            }
        }
        request["stage"] = stage;
        let answer = plan(&serde_json::to_vec(&request).unwrap()).unwrap();
        let envelope = json!({"operation": "hook_review_admission_plan", "request": request});
        let bytes = serde_json::to_vec(&envelope).unwrap();
        let reply = crate::resident_ops::evaluate_resident_bytes(&bytes, None).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&reply).unwrap(), answer);
        answer["routes"].clone()
    }

    #[test]
    fn pause_never_admits_a_borrowed_or_unspent_saved_claim() {
        let mut pause = json!({
            "stage": "pause", "action": "reuse", "claim_saved_approval": false, "claimed": false,
        });
        assert_eq!(routes(pause.clone()), json!([]));
        pause["claim_saved_approval"] = json!(true);
        assert_eq!(routes(pause.clone()), json!(["pause", "direct", "legacy"]));
        pause["claimed"] = json!(true);
        assert_eq!(routes(pause.clone()), json!([]));
        pause["harness"] = json!("omp");
        pause["action"] = json!("saved_decision");
        assert_eq!(routes(pause.clone()), json!([]));
        pause["action"] = json!("queue");
        assert_eq!(routes(pause), json!([]));
    }

    #[test]
    fn final_delivery_requires_accepted_evidence_and_a_completed_allow() {
        let mut live =
            json!({"stage": "live", "completed": true, "action": "allow", "handled": false});
        assert_eq!(routes(live.clone()), json!(["direct", "legacy"]));
        for (field, value) in [
            ("completed", json!(1)),
            ("action", json!("block")),
            ("handled", json!(true)),
            ("approval_reuse_status", json!("pending")),
            ("direct", json!(false)),
        ] {
            let mut changed = live.clone();
            changed[field] = value;
            assert_eq!(routes(changed), json!([]));
        }
        live["approval_reuse_status"] = Value::Null;
        assert_eq!(routes(live), json!([]));
        let worker = json!({"stage": "worker", "claim_saved_approval": false});
        assert_eq!(routes(worker), json!([]));
    }
}
