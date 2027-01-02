//! Resident-owned ordering for a paused native PreToolUse review.
//!
//! This operation is deliberately a small, typed disposition plan.  The
//! daemon supplies the already-bound outcomes it has obtained from the other
//! native operations and executes only the returned action.  Keeping the
//! precedence here prevents a later queue or retry branch from accidentally
//! outranking a block or a saved decision.

use guard_command::hook_responses::{pre_tool, Object};
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::guard_store_args::Args;
use crate::guard_store_db::{StoreError, StoreResult};
use crate::guard_store_native_review_consume;

#[path = "hook_review_approval_handoff.rs"]
pub(crate) mod handoff;
#[path = "hook_review_preview.rs"]
mod preview;
#[path = "hook_review_selection.rs"]
pub(crate) mod selection;

pub(crate) const FEATURE: &str = "hook-review-pause-v1";
pub(crate) const REUSE_FALLBACK_FEATURE: &str = "hook-review-pause-reuse-fallback-v1";
pub(crate) const INSPECTION_FEATURE: &str = "hook-review-inspection-response-v1";
pub(crate) const CLI_COMMAND: &str = "hook-review-pause";
pub(crate) const CLI_FEATURE: &str = "native-hook-review-pause-standalone-v1";
pub(crate) const PENDING_FEATURE: &str = "native-hook-review-pause-pending-v1";
const REQUEST_SCHEMA: &str = "guard-hook-review-pause-request.v1";
pub(crate) const RESULT_SCHEMA: &str = "guard-hook-review-pause-result.v1";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) schema: String,
    pub(crate) request_id: String,
    pub(crate) custom_blocked: bool,
    pub(crate) policy_binding_valid: bool,
    pub(crate) exact_command_blocked: bool,
    pub(crate) saved_decision: bool,
    pub(crate) custom_response: bool,
    pub(crate) reuse: Option<String>,
    pub(crate) containment_receipt_only: bool,
    pub(crate) package_response: bool,
    pub(crate) retry_peek: bool,
    #[serde(default)]
    pub(crate) include_reuse_fallback: bool,
    pub(crate) pending_harness: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PauseContinuation {
    saved_decision: bool,
    custom_response: bool,
    containment_receipt_only: bool,
    package_response: bool,
}

impl PauseContinuation {
    pub(crate) fn from_wire(raw: &Value) -> StoreResult<Self> {
        Self::deserialize(raw)
            .map_err(|_| StoreError::Invalid("native_hook_review_pause_plan_invalid"))
    }

    pub(crate) fn preview(&self, reuse: Value) -> Value {
        let action = self.action(!reuse.is_null());
        json!({
            "reuse": reuse,
            "action": action,
            "without_reuse": (action == "reuse").then(|| self.action(false)),
        })
    }

    pub(crate) fn action(&self, has_reuse: bool) -> &'static str {
        if self.saved_decision {
            "saved_decision"
        } else if self.custom_response {
            "custom_response"
        } else if has_reuse {
            "reuse"
        } else if self.containment_receipt_only {
            "containment"
        } else if self.package_response {
            "package_response"
        } else {
            "queue"
        }
    }
}

/// The terminal reply and legacy scalar transports share the renderer's
/// status markers. A pending grant never enters the accepted-call renderer.
fn reuse_delivery() -> Value {
    let mut routes = json!({"pending": {"operation": "kept_for_retry"}});
    for outcome in ["allowed", "blocked"] {
        if let Some((decision, action, status)) =
            crate::hook_direct::saved_decision::consume::reuse_fields(outcome)
        {
            // Earlier peers omit policy_action. When supplied it must
            // agree with the completed spend, including nested decisions.
            routes[outcome] = json!({
                "operation": "review_reuse",
                "response": {
                    "fields": {"approval_reuse_status": [status]},
                    "optional": {
                        "policy_action": [action],
                        "continue": if decision == "allow" { json!(true) } else { json!([]) },
                    },
                    "alternatives": verdict_fields(decision)
                }
            });
        }
    }
    routes
}

/// At least one verdict must be present. A harness may supply both forms,
/// in which case neither may contradict the completed disposition.
fn verdict_fields(decision: &str) -> Value {
    json!({
        "decision": [decision],
        "hookSpecificOutput": {"permissionDecision": [decision], "hookEventName": ["PreToolUse"]}
    })
}

/// Pack the same continuations for checking a legacy peer before a spend.
/// Each leaf contains the dispositions without and with a reuse candidate.
pub(crate) fn delivery_plan() -> Value {
    let mut rows = Vec::new();
    let mut previews = json!({});
    let mut scalar_replies = json!({});
    let mut fallback = std::collections::BTreeSet::new();
    let mut preferred = std::collections::BTreeSet::new();
    for saved_decision in [false, true] {
        for custom_response in [false, true] {
            for containment_receipt_only in [false, true] {
                for package_response in [false, true] {
                    let plan = PauseContinuation {
                        saved_decision,
                        custom_response,
                        containment_receipt_only,
                        package_response,
                    };
                    // A claimed reply and an older peek must agree with the
                    // store on both the action and the lost-grant fallback.
                    let choices = [Value::Null, json!("pending")].map(|reuse| {
                        let reply = plan.preview(reuse);
                        json!([reply["action"], reply["without_reuse"]])
                    });
                    let key = plan.action(false);
                    debug_assert!(previews[key].is_null() || previews[key] == json!(choices));
                    previews[key] = json!(choices);
                    scalar_replies[key] = json!([Value::Null, json!("allowed"), json!("blocked")]
                        .map(|outcome| plan.preview(outcome)));
                    if plan.action(true) == "reuse" {
                        fallback.insert(plan.action(false));
                    } else {
                        preferred.insert(plan.action(true));
                    }
                    rows.push(json!([
                        [
                            saved_decision,
                            custom_response,
                            containment_receipt_only,
                            package_response
                        ],
                        [plan.action(false), plan.action(true)],
                    ]));
                }
            }
        }
    }
    let mut expired = preferred.clone();
    expired.insert("expired");
    let mut inspection = preferred.clone();
    inspection.extend(&fallback);
    let mut terminal = inspection.clone();
    terminal.insert("expired");
    let reuse = reuse_delivery();
    json!({
        "replies": {
            // Only the prior read-only protocol lacks a disposition. Never
            // select it as a retry after a store call, or for a spend.
            "lookup": {
                "features": [FEATURE, REUSE_FALLBACK_FEATURE],
                "route": ["claim_saved_approval", [false], ["$deadline", [false],
                    ["version", ["3.62.0"], [FEATURE, [true], [REUSE_FALLBACK_FEATURE,
                        [false], "scalar", "plan"], "plan"], "plan"], "plan"], "plan"],
                "plan": "select_claimed_native_review",
                "scalar": "settle_claimed_native_review",
                "responses": scalar_replies,
            },
            "preferred": preferred,
            "fallback": fallback,
            "previews": previews,
            "markers": [
                [null, [null, "allowed", "blocked", "pending"], [false, false]],
                ["terminal_reuse", [null, "allowed", "blocked", "pending"], [true, false]],
                ["selected_without_spend", [null, "blocked"], [false, true]]
            ],
            "inspection": {"empty": inspection, "reuse": ["blocked"]},
            "expired": {"empty": expired, "reuse": ["pending"]},
            "terminal": {"empty": terminal, "reuse": ["allowed", "blocked", "pending"]},
            "early": ["custom_block", "policy_binding", "exact_command_block"],
            "receipt": {
                "fields": {"policy_action": ["review", "sandbox-required", "block"]},
                "optional": {"continue": [], "approval_reuse_status": []},
                "alternatives": verdict_fields("deny")
            }
        },
        "handoff": handoff::project(),
        "admission": crate::hook_review_admission_plan::delivery_plan(),
        "failures": {
            "binding": {
                "reason": "HOL Guard could not bind this review to its native policy.",
                "reason_code": "native_review_policy_binding_invalid"
            },
            "completion": {
                "reason": "HOL Guard could not confirm the native approval completion.",
                "reason_code": "native_review_reuse_completion_unavailable"
            }
        },
        "dispatch": handoff::dispatch(&reuse),
        "reuse": reuse,
        "fields": ["saved_decision", "custom_response", "containment_receipt_only", "package_response"],
        "rows": rows,
    })
}

/// Let a read-only reuse lookup also choose the disposition in the same store call.
pub(crate) fn settle_reuse(connection: &Connection, args: &Args<'_>) -> StoreResult<Value> {
    let invalid = || StoreError::Invalid("native_hook_review_pause_plan_invalid");
    let select_expired_retry = args.flag("select_expired_retry")?;
    let Some(raw_plan) = args.raw("pause_plan") else {
        if select_expired_retry {
            return Err(invalid());
        }
        return guard_store_native_review_consume::settle(connection, args);
    };
    if args.flag("spend")? || !args.flag("peek")? || args.raw("spend_before_ms").is_some() {
        return Err(invalid());
    }
    let plan = PauseContinuation::from_wire(raw_plan)?;
    let select_without_spend = args.flag("select_without_spend")?;
    if select_expired_retry {
        if select_without_spend {
            return Err(invalid());
        }
        let reuse = guard_store_native_review_consume::settle(connection, args)?;
        let pending = reuse.as_str() == Some("pending");
        let action = if pending {
            plan.action(true)
        } else {
            "expired"
        };
        let response = if action == "reuse" {
            pending_response(args)?
        } else {
            Value::Null
        };
        return Ok(json!({
            "action": action,
            "reuse": (action == "reuse").then_some("pending"),
            "response": response,
        }));
    }
    if select_without_spend {
        // A live review whose caller owns the final claim can honor a block,
        // but must leave an unspent approval for that caller to handle.
        let reuse = guard_store_native_review_consume::settled(connection, args, false)?;
        if let Some(verdict) = args.opt_object("inspection_verdict")? {
            return crate::hook_review_reuse_completion::inspect_selection(
                args, &plan, verdict, &reuse,
            );
        }
        let mut reply = plan.preview(reuse);
        reply["selected_without_spend"] = json!(true);
        return Ok(reply);
    }
    let reuse = guard_store_native_review_consume::settle(connection, args)?;
    let mut reply = plan.preview(reuse);
    if args.flag("include_terminal_reuse")? {
        reply["terminal_reuse"] = json!(true);
    }
    Ok(reply)
}

pub(crate) fn pending_response(args: &Args<'_>) -> StoreResult<Value> {
    // Earlier clients require a null response even for a pending retry.
    if !args.flag("render_expired_retry")? {
        return Ok(Value::Null);
    }
    guard_command::hook_responses::fail_closed::kept_for_retry(args.str("harness")?)
        .map(Value::Object)
        .map_err(StoreError::Invalid)
}

pub(crate) fn evaluate(request: &Request) -> Result<Vec<u8>, String> {
    if request.schema != REQUEST_SCHEMA
        || request.request_id.is_empty()
        || request.request_id.len() > 128
        || request
            .reuse
            .as_deref()
            .is_some_and(|value| !matches!(value, "allowed" | "blocked" | "pending"))
    {
        return Err("hook_review_pause_payload_invalid".to_owned());
    }
    let action = disposition(request, request.retry_peek || request.reuse.is_some());
    let mut result = json!({"request_id": request.request_id, "action": action});
    if let Some(harness) = request.pending_harness.as_deref() {
        if request.reuse.as_deref() != Some("pending") || harness.is_empty() {
            return Err("hook_review_pause_payload_invalid".into());
        }
        if action == "reuse" {
            result["response"] = Value::Object(
                guard_command::hook_responses::fail_closed::kept_for_retry(harness)?,
            );
        }
    }
    if request.include_reuse_fallback && action == "reuse" {
        result["without_reuse"] = json!(disposition(request, false));
    }
    crate::resident_protocol::encode_response(&json!({
        "schema": RESULT_SCHEMA,
        "result": result,
    }))
}

pub(crate) fn cli(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() > 64 * 1024 {
        return Err("hook_review_pause_payload_invalid".into());
    }
    let request = serde_json::from_slice(bytes)
        .map_err(|_| "hook_review_pause_payload_invalid".to_owned())?;
    evaluate(&request)
}

fn disposition(request: &Request, has_reuse: bool) -> &'static str {
    if request.custom_blocked {
        "custom_block"
    } else if !request.policy_binding_valid {
        "policy_binding"
    } else if request.exact_command_blocked {
        "exact_command_block"
    } else {
        PauseContinuation {
            saved_decision: request.saved_decision,
            custom_response: request.custom_response,
            containment_receipt_only: request.containment_receipt_only,
            package_response: request.package_response,
        }
        .action(has_reuse)
    }
}

/// Render a disposition that the pause planner has already selected.
/// Keeping the status marker beside the resident's precedence decision makes
/// saved, custom, and retry reuse responses use one canonical response shape.
pub(crate) fn render_response(harness: &str, verdict: &Object, status: &str) -> Value {
    let mut response = pre_tool(harness, verdict);
    response.insert("approval_reuse_status".to_owned(), json!(status));
    Value::Object(response)
}

pub(crate) fn containment_response(harness: &str, verdict: &Object) -> Object {
    let mut response = pre_tool(harness, verdict);
    // The sink needs the review marker to re-ask as the issued call.
    if verdict.get("policy_action").and_then(Value::as_str) == Some("review")
        && response.get("decision").and_then(Value::as_str) != Some("allow")
    {
        response.insert("policy_action".into(), json!("review"));
    }
    response
}

#[cfg(test)]
#[path = "hook_review_pause_op_tests.rs"]
mod tests;
