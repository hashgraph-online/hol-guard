//! Compile the approval handoff before a hook samples its fence and deadline.
//! Never wait on a second process between observing a binding and using it.

use serde_json::{json, Value};

pub(crate) fn spend_cutoff(clock: &Value) -> Option<i64> {
    let millis = (clock["wall"].as_f64()? + clock["remaining"].as_f64()?) * 1000.0;
    if !millis.is_finite() || millis < i64::MIN as f64 || millis >= i64::MAX as f64 {
        return None;
    }
    Some(millis as i64)
}

fn before_review(claim: bool, claimed: bool, bound: bool) -> Value {
    // Even an inspection must stage a claimed retry's evidence. Its final
    // binding can change while the host is preparing the response.
    let settle = claim && bound;
    json!({
        "claim_in_review": settle && !claimed,
        "defer_recording": claimed,
        "spend_after_check": settle && claimed,
    })
}

/// Sample the publisher again only for an unleased review with a starting
/// token. Two absent tokens never establish authority to spend an approval.
fn binding_plan() -> Value {
    let fence = "native_command_control_fence_unavailable";
    let routes = [false, true].map(|unleased| {
        [false, true].map(|present| {
            let compare = unleased && present;
            let refusal =
                [false, true].map(|equal| (unleased && !(present && equal)).then_some(fence));
            json!({"compare": compare, "bound": !unleased || present, "refusal": refusal})
        })
    });
    json!({
        "routes": routes,
        "fence": fence,
        "deadline": "native_review_deadline_exceeded",
        "settlement": "native_saved_approval_unavailable",
        "refresh": "native_control_binding_unavailable"
    })
}

pub(super) fn pause(claim: bool, claimed: bool, expired: bool) -> Value {
    // A claimed retry must carry even an expired spend deadline. Only the
    // owner can tell whether an earlier attempt already consumed the grant.
    let preview = match (claim, claimed, expired) {
        (_, true, _) => "claimed",
        (_, false, true) => "expired",
        (true, false, false) => "terminal",
        (false, false, false) => "inspect",
    };
    let peek = expired && claim && !claimed;
    let spend = claim && !peek;
    let late = match preview {
        "expired" => vec!["saved_decision", "custom_response", "pending"],
        "claimed" => vec!["pending"],
        "terminal" => vec!["pending", "allowed", "blocked"],
        // A read-only inspection has no settled spend to preserve after expiry.
        _ => vec![],
    };
    json!({"preview": preview, "peek": peek, "spend": spend, "late": late})
}

/// A preview can advertise completion support even when this call only
/// requested inspection. Only terminal intent may use that capability.
/// A scalar settlement is permitted after a local size refusal, never after
/// handing a terminal request to the store and losing the reply.
pub(super) fn resume(facts: &Value) -> &'static str {
    let preview = facts["preview"].as_str().unwrap_or_default();
    let inspected = facts["$inspected"] == true;
    let terminal = facts["$terminal"] == true;
    let reuse = facts["action"] == "reuse";
    if preview == "expired" && !inspected && facts["hint"] == "pending" {
        // A saved or custom decision still outranks a pending reuse.
        return if reuse { "retry" } else { "late_selection" };
    }
    if !reuse {
        return "selection";
    }
    match (preview, inspected, terminal) {
        ("inspect", true, false) => "deliver",
        ("terminal", false, true) => "complete",
        ("terminal" | "inspect", false, _) => "settle",
        _ => "reject",
    }
}

fn resume_plan(preview: &str) -> Value {
    crate::resident_hook_handoff::project_routes(
        &[
            ("action", json!(["reuse"])),
            ("hint", json!(["pending"])),
            ("$inspected", json!([true])),
            ("$terminal", json!([true])),
        ],
        &mut json!({"preview": preview}),
        resume,
    )
}

/// Only a reuse disposition may carry a settlement. Missing or unexpected
/// pairs have no operation, even if the peer supplied a saved response.
pub(super) fn dispatch(reuse: &Value) -> Value {
    let mut routes = vec![
        json!([["saved_decision", null], "saved"]),
        json!([["custom_response", null], "custom"]),
        json!([["containment", null], "containment"]),
        json!([["package_response", null], "package_then_queue"]),
        json!([["queue", null], "queue"]),
    ];
    for outcome in ["allowed", "blocked", "pending"] {
        routes.push(json!([["reuse", outcome], reuse[outcome]["operation"]]));
    }
    Value::Array(routes)
}

fn settlement() -> Value {
    json!({"allowed": "deliver", "unchanged": "deliver", "pending": "kept_for_retry"})
}

/// The host retains the grant identity and the reviewed answer. Sample the
/// binding and perform the selected writes in one callback, with no IPC
/// between the last local observation and the spend. Never replay it.
pub(crate) fn finalize_claim(
    input: &Value,
    mut call: impl FnMut(Value) -> Result<Value, String>,
) -> Result<Value, String> {
    const INVALID: &str = "native_hook_edge_invalid_response";
    let flag = |key: &str| input[key].as_bool().ok_or(INVALID);
    let binding = binding_plan();
    let route = &binding["routes"][usize::from(flag("unleased")?)][usize::from(flag("present")?)];
    if route["bound"] != true {
        return Ok(json!({"failure":binding["fence"]}));
    }
    let event = input["event"].as_str().ok_or(INVALID)?;
    let harness = input["harness"].as_str().ok_or(INVALID)?;
    let rows = crate::hook_direct_evidence::worker();
    let row = rows.get(event).unwrap_or(&rows["*"]);
    let writers = row["claimed"][usize::from(flag("uncertain")?)][usize::from(flag("combined")?)]
        .as_array()
        .ok_or(INVALID)?;
    let has = |op: &str| writers.iter().any(|v| v == op);
    let spend = before_review(flag("claim")?, true, true)["spend_after_check"] == true;
    // Freeze the answer-by time before the final binding check. A delayed
    // callback or a busy writer must never extend the grant's spend window.
    let mut store = Value::Null;
    if spend {
        store = json!({
            "method":"finish_claimed_native_review",
            "args":{
                "harness":harness, "claim_saved_approval":true, "render_expired_retry":true,
                "final_review":{"approval_reuse_status":input["reuse_status"]},
            }
        });
        if !input["clock"].is_null() {
            store["args"]["spend_before_ms"] = json!(spend_cutoff(&input["clock"]).ok_or(INVALID)?);
        }
    }
    let result = call(json!({
        "op":"commit_claim","compare":route["compare"],"receipt":has("receipt"),"store":store
    }))?;
    if result["bound"] != true {
        return Ok(json!({"failure":binding["fence"]}));
    }
    if spend {
        let spent = &result["spent"];
        let outcome = spent
            .as_str()
            .and_then(|status| settlement().get(status).cloned());
        if outcome.as_ref().and_then(Value::as_str) != Some("deliver") {
            let kept = Value::Object(guard_command::hook_responses::fail_closed::kept_for_retry(
                harness,
            )?);
            if spent == &kept || outcome.as_ref().and_then(Value::as_str) == Some("kept_for_retry")
            {
                return Ok(json!({"response":kept}));
            }
            if has("flush_on_failure") {
                call(json!({"op":"receipt"}))?;
            }
            return Ok(json!({"failure":binding["settlement"]}));
        }
    }
    if has("activity") {
        call(json!({"op":"activity","receipt":has("receipt")}))?;
    }
    Ok(json!({"deliver":true}))
}

pub(super) fn project() -> Value {
    let mut review = Vec::new();
    let mut selection = Vec::new();
    let mut reuse = json!({});
    for preview in ["inspect", "expired", "terminal", "claimed"] {
        reuse[preview] = resume_plan(preview);
    }
    for claim in [false, true] {
        for claimed in [false, true] {
            for bound in [false, true] {
                review.push(json!([
                    [claim, claimed, bound],
                    before_review(claim, claimed, bound)
                ]));
            }
            for expired in [false, true] {
                selection.push(json!([
                    [claim, claimed, expired],
                    pause(claim, claimed, expired)
                ]));
            }
        }
    }
    json!({
        "binding": binding_plan(),
        "review": review,
        "selection": selection,
        "reuse": reuse,
        "settlement": settlement(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claimed_grants_wait_for_the_final_binding_check() {
        for claim in [false, true] {
            for claimed in [false, true] {
                for bound in [false, true] {
                    let plan = before_review(claim, claimed, bound);
                    assert_eq!(plan["defer_recording"], claimed);
                    let immediate = plan["claim_in_review"] == true;
                    let final_spend = plan["spend_after_check"] == true;
                    assert_eq!(immediate || final_spend, claim && bound);
                    assert!(!immediate || !claimed);
                    assert!(!final_spend || claimed);
                }
            }
        }
    }

    #[test]
    fn expired_and_claimed_previews_never_authorize_another_spend() {
        for preview in ["expired", "claimed", "inspect", "terminal"] {
            for inspected in [false, true] {
                for terminal in [false, true] {
                    for hint in ["allowed", "blocked", "pending"] {
                        let step = resume(&json!({
                            "preview": preview, "action": "reuse", "hint": hint,
                            "$inspected": inspected, "$terminal": terminal,
                        }));
                        if matches!(preview, "expired" | "claimed") {
                            assert!(matches!(step, "reject" | "retry"));
                        }
                        if step == "complete" {
                            assert_eq!((preview, inspected, terminal), ("terminal", false, true));
                        }
                        if inspected {
                            assert!(matches!(step, "reject" | "deliver"));
                        }
                    }
                }
            }
        }
        let saved = json!({"preview":"expired","action":"saved_decision","hint":"pending"});
        assert_eq!(resume(&saved), "late_selection");
    }

    #[test]
    fn late_retries_cannot_turn_into_new_approvals() {
        for claim in [false, true] {
            let retry = pause(claim, false, true);
            assert_eq!(retry["spend"], false);
            assert_eq!(retry["peek"], claim);
            assert_eq!(retry["preview"], "expired");
            let claimed = pause(claim, true, true);
            assert_eq!(claimed["late"], json!(["pending"]));
            assert_eq!(claimed["spend"], claim);
            assert_eq!(claimed["preview"], "claimed");
        }
        assert_eq!(pause(false, false, false)["spend"], false);
        assert_eq!(pause(true, false, false)["preview"], "terminal");
    }
}
