//! Client-local continuation decisions before store access and adapter settlement.
use super::{text, KindResult, ERR_INVALID};
use crate::hook_evidence_store_wire::python_title;
use serde_json::{json, Value};

pub(crate) fn normalize_action(value: &str) -> Result<&'static str, &'static str> {
    match value {
        "allow" | "allow_once" => Ok("allow_once"),
        "block" => Ok("block"),
        _ => Err("continuation_action_invalid"),
    }
}

pub(crate) fn project(args: &Value) -> KindResult {
    match args["op"].as_str() {
        Some("offer" | "apply") => {
            let Some(id) = text(&args["request_id"]) else {
                return Ok(json!({"error":"continuation_request_id_missing"}));
            };
            if args["op"] == "offer" {
                return Ok(json!({"request_id":id}));
            }
            match normalize_action(args["action"].as_str().unwrap_or_default()) {
                Ok(action) => Ok(json!({"request_id":id,"action":action})),
                Err(code) => Ok(json!({"error":code})),
            }
        }
        Some("plan") => settlement_plan(&args["offer"]),
        Some("notification") => {
            let id = text(&args["request_id"]).ok_or(ERR_INVALID)?;
            let harness = python_title(args["harness"].as_str().ok_or(ERR_INVALID)?);
            Ok(json!({
                "request_id":format!("continuation-{id}"),
                "title":"HOL Guard requires a manual retry",
                "message":format!("{harness} cannot continue this approved action automatically. Retry it locally."),
            }))
        }
        _ => Err(ERR_INVALID),
    }
}

// Bind the complete dispatch table before an adapter can perform external I/O.
fn settlement_plan(offer: &Value) -> KindResult {
    let mut effects = json!({});
    for status in [
        "resumed",
        "already_resumed",
        "failed",
        "manual_retry_required",
        "waiting",
        "blocked_not_resumed",
        "unsupported",
    ] {
        effects[status] = json!({
            "adapter": !matches!(status, "blocked_not_resumed" | "unsupported"),
            "cache": status != "waiting",
            "notify": status == "manual_retry_required",
        });
    }
    Ok(json!({
        "identity_hash":super::offer_hash(offer, true)?,
        "correlation_id":offer["correlation_id"].as_str().ok_or(ERR_INVALID)?,
        "capability":offer["capability"].as_str().ok_or(ERR_INVALID)?,
        "effects":effects,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_before_action_and_exact_decision_tokens() {
        let mut args = json!({"op":"apply","action":" allow","request_id":"\u{1f} "});
        assert_eq!(
            project(&args).unwrap()["error"],
            "continuation_request_id_missing"
        );
        args["request_id"] = json!("\u{1c}req ");
        assert_eq!(
            project(&args).unwrap()["error"],
            "continuation_action_invalid"
        );
        for (raw, action) in [
            ("allow", "allow_once"),
            ("allow_once", "allow_once"),
            ("block", "block"),
        ] {
            args["action"] = json!(raw);
            assert_eq!(
                project(&args).unwrap(),
                json!({"request_id":"req","action":action})
            );
        }
        args["op"] = json!("offer");
        assert_eq!(project(&args).unwrap(), json!({"request_id":"req"}));
    }

    #[test]
    fn plan_binds_evidence_and_distinguishes_adapter_from_coordinator() {
        let offer = json!({"correlation_id":"id","capability":"session-resume"});
        let plan = project(&json!({"op":"plan","offer":offer})).unwrap();
        assert_eq!(
            plan["identity_hash"],
            super::super::offer_hash(&offer, true).unwrap()
        );
        assert_eq!(plan["correlation_id"], "id");
        assert_eq!(plan["capability"], "session-resume");
        let effects = &plan["effects"];
        assert_eq!(effects["blocked_not_resumed"]["adapter"], false);
        assert_eq!(effects["waiting"]["cache"], false);
        assert_eq!(
            effects["manual_retry_required"],
            json!({"adapter":true,"cache":true,"notify":true})
        );
        assert_eq!(effects["resumed"]["notify"], false);
    }

    #[test]
    fn retry_copy_uses_only_display_fields() {
        let args = json!({"op":"notification","request_id":"r","harness":"claude-code"});
        assert_eq!(
            project(&args).unwrap(),
            json!({
                "request_id":"continuation-r","title":"HOL Guard requires a manual retry",
                "message":"Claude-Code cannot continue this approved action automatically. Retry it locally.",
            })
        );
    }
}
