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
        Some("validate_offer" | "worker" | "prepare_worker" | "dispatch") => {
            let offer = &args["offer"];
            if let Err(error) = validate_offer(offer) {
                return Ok(json!({"error": error}));
            }
            match args["op"].as_str() {
                Some("worker") => {
                    return Ok(json!({"retry":worker_allowed(offer, &args["action"])}))
                }
                Some("prepare_worker") => {
                    let retry = worker_allowed(offer, &args["action"]);
                    let stamp = stamp(args)?;
                    let fallback = if retry {
                        super::make_result(offer, "failed", "codex_app_server_failed", &stamp)
                    } else {
                        super::make_result(
                            offer,
                            "manual_retry_required",
                            "manual_retry_required",
                            &stamp,
                        )
                    };
                    return Ok(json!({"retry":retry, "fallback":fallback}));
                }
                Some("dispatch") => return dispatch(args),
                _ => {}
            }
            Ok(json!({"valid":true}))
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

pub(crate) fn worker_allowed(offer: &Value, action: &Value) -> bool {
    validate_offer(offer).is_ok()
        && offer["capability"] == "session-resume"
        && offer["harness"] == "codex"
        && action == "allow_once"
}

fn stamp(args: &Value) -> KindResult {
    let now = args["now"].as_str().ok_or(ERR_INVALID)?;
    crate::codex_hook_manifest_iso_time::canonical_aware_iso_datetime(now).ok_or(ERR_INVALID)?;
    Ok(json!({"now":now,"evidence_id":super::public::evidence_id()?}))
}

pub(crate) fn confirmed(status: &str) -> bool {
    matches!(status, "resumed" | "already_resumed")
}

// Rows are indexed by (cancelled, expired) in binary order. A null row
// accepts the answer without polling the caller again. A null cell keeps
// the reply for that observation. Freeze the v1 rows for older residents.
fn worker_outcomes(effects: &Value) -> KindResult {
    let mut rows = json!({});
    for status in effects.as_object().ok_or(ERR_INVALID)?.keys() {
        rows[status] = if confirmed(status) {
            Value::Null
        } else {
            json!([null, "timeout", "cancelled", "cancelled"])
        };
    }
    rows["no_reply"] = json!(["adapter_error", "timeout", "cancelled", "cancelled"]);
    Ok(rows)
}

// Prepare all mutually exclusive outcomes before the adapter can send. A
// cancellation or lost reply must not depend on another runtime request.
fn dispatch(args: &Value) -> KindResult {
    let offer = &args["offer"];
    let mut plan = settlement_plan(offer)?;
    let stamp = stamp(args)?;
    let attached = args["attached_hook_waits"].as_bool().ok_or(ERR_INVALID)?;
    if !matches!(args["action"].as_str(), Some("allow_once" | "block")) {
        return Ok(json!({"error":"continuation_action_invalid"}));
    }
    let decision = super::coordinate(
        &json!({
            "offer":offer, "action":args["action"], "now":stamp["now"],
            "evidence_id":stamp["evidence_id"], "cancelled":false
        }),
        attached,
    )?;
    // Bind interruption precedence before a send. An acknowledged delivery
    // must survive both a late cancellation and an expired client deadline.
    plan["worker_outcomes"] = worker_outcomes(&plan["effects"])?;
    plan["result"] = decision["result"].clone();
    plan["check_cancel"] = json!(args["action"] != "block");
    plan["recheck_cancel"] = json!(plan["result"]["status"] == "waiting");
    for (event, reason) in [
        ("cancelled", "continuation_cancelled"),
        ("timeout", "continuation_adapter_timeout"),
        ("unavailable", "continuation_adapter_isolation_unavailable"),
        ("empty", "continuation_adapter_missing_result"),
        ("adapter_error", "continuation_adapter_failed"),
    ] {
        plan[event] = super::make_result(offer, "failed", reason, &stamp);
    }
    Ok(plan)
}

pub(super) fn opaque(value: &Value) -> bool {
    value.as_str().is_some_and(|id| {
        (8..=128).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}

fn validate_identity(value: &Value) -> Result<(), &'static str> {
    if !value["correlation_id"]
        .as_str()
        .is_some_and(super::correlation)
    {
        return Err("continuation correlation_id violates the Guard Cloud Review contract");
    }
    match value["capability"].as_str() {
        Some("suspended-response" | "session-resume" | "retry-only" | "unsupported") => Ok(()),
        _ => Err("unsupported continuation capability"),
    }
}

fn validate_offer(offer: &Value) -> Result<(), &'static str> {
    validate_identity(offer)?;
    let target = &offer["opaque_target_id"];
    let deadline = &offer["wait_deadline"];
    if !target.is_null() && !opaque(target) {
        return Err("opaque_target_id must be a safe opaque identifier");
    }
    if !deadline.is_null()
        && deadline
            .as_str()
            .and_then(crate::codex_hook_manifest_iso_time::canonical_aware_iso_datetime)
            .is_none()
    {
        return Err("wait_deadline must be timezone-aware");
    }
    if offer["contract_version"] != "guard.harness-continuation.v2" {
        return Err("unsupported continuation capability contract");
    }
    if offer["capability"] == "suspended-response" {
        if offer["original_hook_attached"] != true || deadline.is_null() {
            return Err("suspended-response requires an attached hook and wait deadline");
        }
    } else if offer["original_hook_attached"] != false {
        return Err("only suspended-response may report an attached original hook");
    }
    if offer["capability"] == "session-resume" {
        if target.is_null() {
            return Err("session-resume requires an opaque target identifier");
        }
    } else if !target.is_null() {
        return Err("non-resumable capabilities cannot report a continuation target");
    }
    Ok(())
}

pub(crate) fn validate_result(result: &Value) -> Result<(), &'static str> {
    validate_identity(result)?;
    if !opaque(&result["evidence_id"]) {
        return Err("evidence_id must be a safe opaque identifier");
    }
    if result["completed_at"]
        .as_str()
        .and_then(crate::codex_hook_manifest_iso_time::canonical_aware_iso_datetime)
        .is_none()
    {
        return Err("completed_at must be timezone-aware");
    }
    if !result["reason"]
        .as_str()
        .is_some_and(|s| (1..=128).contains(&s.chars().count()))
    {
        return Err("continuation result requires a bounded reason");
    }
    Ok(())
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
    fn worker_requires_a_bound_codex_target_and_explicit_allow() {
        let mut args = json!({"op":"worker", "action":"allow_once","offer":{
            "correlation_id":"gcr_00000000-0000-4000-8000-000000000001",
            "contract_version":"guard.harness-continuation.v2", "harness":"codex",
            "capability":"session-resume", "opaque_target_id":"thread-1",
            "original_hook_attached":false, "wait_deadline":null
        }});
        assert_eq!(project(&args).unwrap()["retry"], true);
        args["action"] = json!("block");
        assert_eq!(project(&args).unwrap()["retry"], false);
        args["action"] = json!("allow_once");
        args["offer"]["harness"] = json!("pi");
        assert_eq!(project(&args).unwrap()["retry"], false);
        args["offer"]["harness"] = json!("codex");
        for target in [
            json!(null),
            json!("short"),
            json!("invalid path"),
            json!("x".repeat(129)),
        ] {
            args["offer"]["opaque_target_id"] = target;
            assert!(project(&args).unwrap()["error"].is_string());
        }
        args["op"] = json!("validate_offer");
        args["offer"]["opaque_target_id"] = Value::Null;
        args["offer"]["capability"] = json!("suspended-response");
        args["offer"]["original_hook_attached"] = json!(true);
        assert!(project(&args).unwrap()["error"].is_string());
        args["offer"]["wait_deadline"] = json!("2026-01-01T00:00:00");
        assert!(project(&args).unwrap()["error"].is_string());
        args["offer"]["wait_deadline"] = json!("2026-01-01T00:00:00+03:00");
        assert_eq!(project(&args).unwrap()["valid"], true);
        args["offer"]["wait_deadline"] = json!("2026-01-01T00:00:00+02:00:24.123000");
        assert_eq!(project(&args).unwrap()["valid"], true);
    }

    #[test]
    fn evidence_bounds_count_characters_and_reject_unbound_results() {
        let args = json!({"action":"allow_once","offer":{
            "correlation_id":"gcr_00000000-0000-4000-8000-000000000001",
            "capability":"retry-only","harness":"pi"
        },"result":{
            "correlation_id":"gcr_00000000-0000-4000-8000-000000000001",
            "capability":"retry-only","status":"manual_retry_required",
            "evidence_id":"evidence-1","completed_at":"2026-01-01T00:00:00Z",
            "reason":"é".repeat(128)
        }});
        assert!(super::super::project(&args).is_ok());
        for (key, value) in [
            ("correlation_id", json!("malformed")),
            (
                "correlation_id",
                json!("gcr_00000000-0000-4000-8000-000000000002"),
            ),
            ("capability", json!("session-resume")),
            ("evidence_id", json!(null)),
            ("evidence_id", json!("evidence/path")),
            ("completed_at", json!("2026-01-01T00:00:00")),
            ("reason", json!("")),
            ("reason", json!("é".repeat(129))),
        ] {
            let mut invalid = args.clone();
            invalid["result"][key] = value;
            assert!(super::super::project(&invalid).is_err());
        }
    }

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
    fn dispatch_binds_failures_and_live_wait_before_adapter_execution() {
        let mut args = json!({"op":"dispatch","action":"allow_once","attached_hook_waits":true,
        "now":"2026-10-01T00:00:00Z","offer":{
            "correlation_id":"gcr_00000000-0000-4000-8000-000000000001",
            "contract_version":"guard.harness-continuation.v2","harness":"codex",
            "capability":"suspended-response","original_hook_attached":true,
            "wait_deadline":"2026-10-01T00:01:00Z"
        }});
        let plan = project(&args).unwrap();
        assert_eq!(plan["result"]["status"], "waiting");
        assert_eq!(plan["recheck_cancel"], true);
        let legacy: Value = serde_json::from_str(include_str!(
            "../../../../src/codex_plugin_scanner/guard/contracts/continuation-worker-outcomes.v1.json"
        )).unwrap();
        assert_eq!(plan["worker_outcomes"], legacy);
        assert!(legacy["resumed"].is_null() && legacy["already_resumed"].is_null());
        assert_eq!(
            legacy["failed"],
            json!([null, "timeout", "cancelled", "cancelled"])
        );
        assert_eq!(legacy["no_reply"][0], "adapter_error");
        assert!(plan.get("error").is_none());
        for event in [
            "timeout",
            "cancelled",
            "unavailable",
            "empty",
            "adapter_error",
        ] {
            let evidence = &plan[event];
            validate_result(evidence).unwrap();
            assert_eq!(evidence["status"], "failed");
            assert_eq!(evidence["evidence_id"], plan["result"]["evidence_id"]);
            assert_eq!(evidence["correlation_id"], args["offer"]["correlation_id"]);
        }
        args["attached_hook_waits"] = json!(false);
        assert!(project(&args).unwrap()["result"].is_null());
        args["action"] = json!("block");
        let plan = project(&args).unwrap();
        assert_eq!(plan["result"]["status"], "blocked_not_resumed");
        assert_eq!(plan["check_cancel"], false);
        args["action"] = json!("unknown");
        assert_eq!(
            project(&args).unwrap()["error"],
            "continuation_action_invalid"
        );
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
