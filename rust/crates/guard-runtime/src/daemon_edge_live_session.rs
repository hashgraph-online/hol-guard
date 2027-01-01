//! One authenticated continuation, from the worker probe through settlement.
//! The library owns process-local handles. Only the signed message can supply
//! a prepared claim, a previous answer or an already completed store write.
use crate::hook_adapter_op::codex_live_input;
use crate::resident_query_driver::{emit, receive};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

pub(crate) const COMMAND: &str = "codex-live-session";
pub(crate) const FEATURE: &str = "codex-live-session-v1";
pub(crate) const WITNESS_FEATURE: &str = "codex-live-session-witness-v1";
pub(crate) const RECORD_FEATURE: &str = "codex-live-session-witness-v2";
const INVALID: &str = "invalid_arguments";
const LIMIT: usize = 8 * 1024 * 1024;

/// Select the review inputs already bound to the waiting approval by the store.
/// An absent projection leaves older residents' preparation usable.
pub(crate) fn codex_live_projected_review(prepared: &Value, request_id: &str) -> Option<Value> {
    let original = prepared.get("original_input")?;
    let projected = &prepared["precheck"];
    let facts = &projected["facts"];
    if facts["request_id"] != request_id
        || facts["authority_resolved"] != prepared["authority_resolved"]
    {
        return Some(Value::Null);
    }
    Some(validated_review(original, &projected["workspace"], Some(request_id)).unwrap_or_default())
}

fn validated_review(original: &Value, workspace: &Value, expected: Option<&str>) -> Option<Value> {
    let precheck = &original["precheck"];
    let payload = &original["hook_payload"];
    let claimed_hash = &precheck["claimed_saved_allow_hash"];
    let claimed_id = &precheck["claimed_approval_request_id"];
    let valid_claim = (claimed_hash.is_null() && claimed_id.is_null())
        || (claimed_hash.as_str().is_some_and(|hash| !hash.is_empty())
            && expected.is_some()
            && claimed_id.as_str() == expected);
    if original.as_object().is_none_or(|fields| fields.len() != 2)
        || !(workspace.is_null() || workspace.is_string())
        || !payload.is_array()
        || precheck["review_required"] != true
        || !precheck.as_object().is_some_and(|fields| {
            fields.len() == 3
                && fields.contains_key("claimed_saved_allow_hash")
                && fields.contains_key("claimed_approval_request_id")
        })
        || !valid_claim
    {
        return None;
    }
    Some(json!({
        "workspace": workspace,
        "claimed_saved_allow_hash": claimed_hash,
        "claimed_approval_request_id": claimed_id,
    }))
}

fn project(input: &Value, prepared: &Value, id: &str) -> Option<Value> {
    if prepared.get("original_input").is_some() {
        return Some(prepared.clone());
    }
    let resolved = prepared["authority_resolved"].as_bool()?;
    let check = match prepared.get("precheck") {
        Some(value) => value.clone(),
        None => crate::hook_artifact_compose_codex_live_allow::prepared_precheck(
            &prepared["request"],
            &prepared["previous"],
            id,
            resolved,
        ),
    };
    if check["facts"]["request_id"] != id || check["facts"]["authority_resolved"] != resolved {
        return None;
    }
    let original = codex_live_input::store_projection(input, &check)?;
    Some(json!({"precheck":check,"authority_resolved":resolved,"original_input":original}))
}

fn continue_call(
    args: Value,
    signed: bool,
    admission: &Value,
    mut call: impl FnMut(Value) -> Result<Value, String>,
) -> Result<Value, String> {
    let payload = &args["payload"];
    let routed = signed && payload.get("projected_hook_payload").is_some();
    let effects = || {
        json!({"op":"effects","generation":args["outbox_generation"],
        "failure":args["failure"],"repaired":routed && payload["store_permissions_repaired"] == true})
    };
    if signed && args["store_effects"] == true {
        call(effects())?;
        return Ok(json!({"notified":true}));
    }
    let probe = signed && args["probe"] == true;
    if !probe && (!payload.is_object() || args["request_id"].as_str().is_none_or(str::is_empty)) {
        return Err(INVALID.into());
    }
    let host = call(json!({"op":"bind","home_dir":args["home_dir"],
        "port":args["port"],"daemon_pid":args["daemon_pid"],"probe":probe}))?;
    if signed && (!host["home_dir"].is_string() || host["home_dir"] != args["home_dir"]) {
        return Err(INVALID.into());
    }
    if probe {
        return Ok(json!({"prepared_protocol":super::LIVE_PREPARED_PROTOCOL,
            "projected_hook_payload":true,"cwd":host["cwd"]}));
    }
    let id = args["request_id"].as_str().ok_or(INVALID)?;
    let (original, mut prepared) = if signed {
        call(effects())?;
        (args["original"].clone(), args["prepared"].clone())
    } else {
        let state = call(json!({"op":"prepare","request_id":id}))?;
        (state["original"].clone(), state["prepared"].clone())
    };
    let (review, wire) = if signed && args.get("projected_review").is_some() {
        let wire = if routed {
            payload["projected_hook_payload"].clone()
        } else {
            codex_live_input::review_payload(payload["hook_input"].as_str().ok_or(INVALID)?)
                .unwrap_or_default()
        };
        (args["projected_review"].clone(), wire)
    } else {
        if prepared.is_null() {
            prepared = call(json!({"op":"fallback","request_id":id,"now":args["now"]}))?;
        }
        let bound = project(&original, &prepared, id).unwrap_or_default();
        (
            codex_live_projected_review(&bound, id).unwrap_or_default(),
            bound["original_input"]["hook_payload"].clone(),
        )
    };
    let mut fresh = Value::Null;
    if review.is_object() && wire.is_array() {
        let settled = signed && args["worker_step"] == "settle";
        let budget = if signed {
            args["verified_budget_ms"].as_u64().ok_or(INVALID)?
        } else {
            super::FRESH_REVIEW_BUDGET_MS
        };
        // Direct calls already hold the store projection. Avoid spending the
        // fresh review budget on another round trip for routing metadata.
        // Only signed daemon observations can attest workspace readiness.
        let pre_tool = routed
            || (!signed
                && codex_live_input::worker_event(&wire).as_deref()
                    == Some(super::FRESH_REVIEW_EVENT));
        let answer = call(json!({
            "op":"worker","wire":wire,"review":review,"settled":settled,
            "budget":budget,"event":pre_tool.then_some(super::FRESH_REVIEW_EVENT),
            "route":pre_tool.then_some(crate::hook_worker_route::DEFAULT),
            "observed":routed && payload["workspace_policy_observed"] == true
        }))?;
        if answer["decoded"] == true {
            let response = if settled {
                &args["fresh_review"]
            } else {
                &answer["response"]
            };
            if response.is_object() {
                fresh = response.clone();
            }
        }
    }
    if signed && args["review_only"] == true {
        return Ok(json!({"fresh_review":fresh}));
    }
    let mut result = if signed && args["settled"].is_object() {
        args["settled"].clone()
    } else {
        let evidence = if original.is_object() && fresh.is_object() {
            json!({"original":original,"workspace":review["workspace"]})
        } else {
            Value::Null
        };
        call(
            json!({"op":"complete","request_id":id,"fresh_review":fresh,"original_review_input":evidence}),
        )?
    };
    if fresh.is_object()
        && result["completed"] == true
        && result["action"] == "allow"
        && result
            .get("review_admission_handled")
            .is_none_or(|flag| flag == false)
    {
        if admission.is_object() {
            let routes = crate::hook_review_admission_plan::final_routes(
                admission,
                "codex",
                &fresh,
                Some(&result),
            );
            if admission["record"] == true {
                crate::hook_review_admission_plan::record_routes(
                    &fresh["approval_reuse_status"],
                    &routes,
                    |route| {
                        call(
                            json!({"op":"witness","route":route,"workspace":review["workspace"],
                        "status":fresh["approval_reuse_status"]}),
                        )
                    },
                )?;
            } else if routes.as_array().is_some_and(|rows| !rows.is_empty()) {
                call(
                    json!({"op":"witness","routes":routes,"workspace":review["workspace"],
                    "response":fresh}),
                )?;
            }
        } else {
            // Retain the original callback shape for installed v1 hosts.
            call(
                json!({"op":"witness","response":fresh,"workspace":review["workspace"],"result":result}),
            )?;
        }
    }
    result
        .as_object_mut()
        .ok_or(INVALID)?
        .remove("review_admission_handled");
    Ok(
        json!({"body":result,"status":super::live_completion_status(result["completed"]==true),"no_store":false}),
    )
}

// Read-only projection for callers with a local reviewer. No callbacks,
// store access, or continuation of a signed request are possible here.
fn review_input(frame: &Value) -> Option<Value> {
    let id = frame.get("request_id")?;
    let resolved = frame["authority_resolved"].as_bool()?;
    if !(id.is_null() || id.is_string()) {
        return None;
    }
    let prepared = &frame["prepared"];
    let check = match prepared.get("precheck") {
        Some(value) => value.clone(),
        None => {
            let mut check = crate::hook_artifact_compose_codex_live_allow::prepared_precheck(
                &frame["request"],
                &frame["previous"],
                id.as_str().unwrap_or_default(),
                resolved,
            );
            check["facts"]["request_id"] = id.clone();
            check
        }
    };
    let facts = &check["facts"];
    if facts["request_id"] != *id || facts["authority_resolved"] != resolved {
        return None;
    }
    let original = match prepared.get("original_input") {
        Some(value) => value.clone(),
        None => codex_live_input::store_projection(&frame["input"], &check)?,
    };
    let claimed = if resolved {
        id
    } else {
        &facts["row_request_id"]
    };
    let review = validated_review(&original, &check["workspace"], claimed.as_str())?;
    Some(json!({"workspace":review["workspace"],"original":original}))
}

pub(crate) fn run(mut input: impl BufRead, mut output: impl Write) -> Result<(), String> {
    let request = receive(&mut input, LIMIT)?;
    if let Some(frame) = request.get("review_input") {
        if request.as_object().is_none_or(|fields| fields.len() != 1) {
            return Err(INVALID.into());
        }
        return emit(&mut output, json!({"result":review_input(frame)}), LIMIT);
    }
    let signed = request["signed"].as_bool().ok_or(INVALID)?;
    let args = if signed {
        super::live_verify::verified_message(&request).ok_or(INVALID)?
    } else {
        request["args"].clone()
    };
    let result = continue_call(args, signed, &request["admission"], |request| {
        emit(&mut output, json!({"request":request}), LIMIT)?;
        let reply = if request["op"] == "prepare" {
            // The decoded live input permits 96 levels inside the store and reply envelopes.
            crate::resident_query_driver::receive_with(&mut input, LIMIT, |bytes| {
                crate::strict_json::parse_with_limits(
                    bytes,
                    crate::strict_json::MAX_JSON_COLLECTION_ITEMS,
                    96 + 8,
                )
            })?
        } else {
            receive(&mut input, LIMIT)?
        };
        reply
            .get("value")
            .cloned()
            .ok_or_else(|| INVALID.to_owned())
    })?;
    emit(&mut output, json!({"result":result}), LIMIT)
}
