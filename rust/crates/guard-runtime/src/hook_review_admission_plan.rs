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
