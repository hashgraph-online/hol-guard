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
        Some("settle") => settle(args),
        Some("notification") => {
            let id = text(&args["request_id"]).ok_or(ERR_INVALID)?;
            let harness = python_title(args["harness"].as_str().ok_or(ERR_INVALID)?);
            Ok(json!({
                "request_id":format!("continuation-{id}"),
                "title":"HOL Guard requires a manual retry",
                "message":format!("{harness} cannot continue this approved action automatically. Retry it locally."),
                "approval_url":text(&args["approval_url"]).unwrap_or_default(),
            }))
        }
        _ => Err(ERR_INVALID),
    }
}

fn settle(args: &Value) -> KindResult {
    let result = &args["result"];
    let status = result["status"].as_str().ok_or(ERR_INVALID)?;
    let adapter = args["adapter"].as_bool().ok_or(ERR_INVALID)?;
    for key in ["correlation_id", "capability"] {
        let expected = args["offer"][key].as_str().ok_or(ERR_INVALID)?;
        if result[key].as_str() != Some(expected) {
            return Ok(json!({"error":"continuation adapter returned mismatched evidence"}));
        }
    }
    if adapter
        && !matches!(
            status,
            "resumed" | "already_resumed" | "failed" | "manual_retry_required" | "waiting"
        )
    {
        return Ok(json!({"error":"continuation adapter returned a non-terminal status"}));
    }
    Ok(json!({"cache":status != "waiting","notify":status == "manual_retry_required"}))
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
    fn only_bound_adapter_results_can_trigger_effects() {
        let offer = json!({"correlation_id":"id","capability":"session-resume"});
        let mut args = json!({"op":"settle","adapter":true,"offer":offer,"result":offer});
        for (status, cache, notify) in [
            ("waiting", false, false),
            ("manual_retry_required", true, true),
            ("failed", true, false),
        ] {
            args["result"]["status"] = json!(status);
            assert_eq!(
                project(&args).unwrap(),
                json!({"cache":cache,"notify":notify})
            );
        }
        args["result"]["status"] = json!("blocked_not_resumed");
        assert!(project(&args).unwrap().get("error").is_some());
        args["adapter"] = json!(false);
        assert_eq!(project(&args).unwrap()["cache"], true);
        args["adapter"] = json!(true);
        args["result"]["status"] = json!("manual_retry_required");
        args["result"]["correlation_id"] = json!("other");
        assert_eq!(
            project(&args).unwrap(),
            json!({"error":"continuation adapter returned mismatched evidence"})
        );
    }

    #[test]
    fn retry_copy_uses_only_display_fields() {
        let args = json!({"op":"notification","request_id":"r","harness":"claude-code","approval_url":" url "});
        assert_eq!(
            project(&args).unwrap(),
            json!({
                "request_id":"continuation-r","title":"HOL Guard requires a manual retry",
                "message":"Claude-Code cannot continue this approved action automatically. Retry it locally.",
                "approval_url":"url"
            })
        );
    }
}
