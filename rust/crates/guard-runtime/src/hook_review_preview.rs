//! Drive the pause store exchange. Only a local size refusal can downgrade a
//! terminal request. An uncertain completion is never a reason to spend again.
use super::{PauseContinuation, INSPECTION_FEATURE};
use serde_json::{json, Value};

const INVALID: &str = "native_hook_review_pause_unavailable";

fn matches(value: &Value, spec: &Value) -> bool {
    let Some(map) = value.as_object() else {
        return false;
    };
    let check = |key: &str, rule: &Value| match rule {
        Value::Array(list) => list.contains(&value[key]),
        Value::Object(fields) => {
            value[key].is_object()
                && fields
                    .iter()
                    .all(|(k, v)| v.as_array().is_some_and(|a| a.contains(&value[key][k])))
        }
        Value::Bool(_) => value[key] == *rule,
        _ => false,
    };
    spec["fields"]
        .as_object()
        .is_some_and(|fields| fields.iter().all(|(k, v)| check(k, v)))
        && spec["optional"].as_object().is_some_and(|fields| {
            fields
                .iter()
                .all(|(k, v)| !map.contains_key(k) || check(k, v))
        })
        && spec["alternatives"].as_object().is_some_and(|fields| {
            fields.keys().any(|k| map.contains_key(k))
                && fields
                    .iter()
                    .all(|(k, v)| !map.contains_key(k) || check(k, v))
        })
}

fn completion(harness: &str, reply: &Value) -> bool {
    let response = &reply["response"];
    match reply["reuse"].as_str() {
        None => reply["reuse"].is_null() && response.is_null(),
        Some("pending") => {
            response.is_null()
                || guard_command::hook_responses::fail_closed::kept_for_retry(harness)
                    .is_ok_and(|expected| Value::Object(expected) == *response)
        }
        Some(key) => matches(response, &super::reuse_delivery()[key]["response"]),
    }
}

fn exact(value: &Value, keys: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|map| map.len() == keys.len() && keys.iter().all(|key| map.contains_key(*key)))
}

fn preview(
    plan: &PauseContinuation,
    reply: &Value,
    inspect: bool,
    claimed: bool,
) -> Result<Value, String> {
    let reuse = &reply["reuse"];
    super::selection::valid_reuse(reuse)?;
    let mut expected = plan.preview(reuse.clone());
    let terminal = reply["terminal_reuse"] == true;
    let inspected = reply["selected_without_spend"] == true;
    if terminal && !claimed {
        expected["terminal_reuse"] = json!(true);
    }
    if inspected && inspect && !terminal && (reuse.is_null() || reuse == "blocked") {
        expected["selected_without_spend"] = json!(true);
    }
    if expected != *reply {
        return Err(INVALID.into());
    }
    let action = &expected["action"];
    Ok(
        json!({"action":action,"reuse":if claimed&&action!="reuse"{&Value::Null}else{reuse},"fallback":expected["without_reuse"],"terminal":terminal,"inspected":inspected,"selected":claimed}),
    )
}

fn decode(facts: &Value, mode: &str, reply: &Value) -> Result<Value, String> {
    let harness = facts["harness"].as_str().ok_or(INVALID)?;
    let lost = json!({"lost":true});
    if mode == "complete" {
        return Ok(
            if exact(reply, &["reuse", "response"]) && completion(harness, reply) {
                reply.clone()
            } else {
                lost
            },
        );
    }
    let plan = PauseContinuation::from_wire(&facts["inputs"]).map_err(|_| INVALID)?;
    if !reply.is_object() {
        if reply.is_string() && super::selection::valid_reuse(reply).is_ok() {
            return Ok(json!({"reuse":reply}));
        }
        return Ok(if mode == "terminal" && !reply.is_null() {
            lost
        } else {
            json!({})
        });
    }
    if !matches!(mode, "inspection" | "expired" | "terminal")
        || !exact(reply, &["action", "reuse", "response"])
    {
        return preview(
            &plan,
            reply,
            matches!(mode, "inspection" | "inspect"),
            false,
        );
    }
    let contract = super::delivery_plan();
    let rules = &contract["replies"][mode];
    let admits = |list: &str, key: &str| {
        rules[list]
            .as_array()
            .is_some_and(|items| items.contains(&reply[key]))
    };
    let valid = if reply["action"] == "reuse" {
        admits("reuse", "reuse") && completion(harness, reply)
    } else {
        admits("empty", "action")
            && reply["reuse"].is_null()
            && (reply["response"].is_null()
                || (reply["action"] == "containment"
                    && plan.containment_receipt_only
                    && matches(&reply["response"], &contract["replies"]["receipt"])))
    };
    if !valid {
        return if mode == "terminal" {
            Ok(lost)
        } else {
            Err(INVALID.into())
        };
    }
    let mut selection = reply.clone();
    selection["selected"] = json!(true);
    Ok(selection)
}

pub(super) fn drive(
    facts: &Value,
    mode: &str,
    call: &mut impl FnMut(Value) -> Result<Value, String>,
) -> Result<Value, String> {
    let peer = &facts["peer"];
    let supports = |name: &str| {
        peer["features"]
            .as_array()
            .is_some_and(|features| features.iter().any(|value| value == name))
    };
    if mode == "claimed" {
        // Negotiate before touching the store. Even a read can record an
        // audit, so a missing acknowledgement cannot be retried.
        let plan = PauseContinuation::from_wire(&facts["inputs"]).map_err(|_| INVALID)?;
        let claim = facts["claim"].as_bool().ok_or(INVALID)?;
        let scalar = !claim
            && peer["identified"] == true
            && peer["version"] == "3.62.0"
            && supports(super::FEATURE)
            && !supports(super::REUSE_FALLBACK_FEATURE);
        let reply = call(
            json!({"op":"claimed","plan":(!scalar).then_some(&facts["inputs"]),
            "spend_before_ms":claim.then_some(&facts["spend_before_ms"])}),
        )?;
        if reply["failed"] == true || reply.get("value").is_none() {
            return Err(INVALID.into());
        }
        if scalar {
            let value = &reply["value"];
            if !value.is_null() && !matches!(value.as_str(), Some("allowed" | "blocked")) {
                return Err(INVALID.into());
            }
            return preview(&plan, &plan.preview(value.clone()), false, true);
        }
        return preview(&plan, &reply["value"], false, true);
    }
    let complete = mode == "complete";
    if facts["effect"] != true {
        return Ok(if complete {
            json!({"not_sent":true})
        } else {
            json!({"missing":true})
        });
    }
    let method = if complete {
        "complete_native_review_reuse"
    } else {
        "settle_native_review_reuse"
    };
    let mut args = if complete {
        json!({"spend":true,"render_expired_retry":true})
    } else {
        json!({"spend":false,"peek":true,"pause_plan":facts["inputs"],"include_terminal_reuse":true})
    };
    let mut kind = mode;
    match mode {
        "inspect" => {
            args["select_without_spend"] = json!(true);
            if facts["has_verdict"] == true && supports(INSPECTION_FEATURE) {
                kind = "inspection"
            }
        }
        "expired" => {
            args["select_expired_retry"] = json!(true);
            args["render_expired_retry"] = json!(true);
        }
        "terminal" | "complete" | "preview" => {}
        _ => return Err(INVALID.into()),
    }
    let mut step = json!({"op":"effect","method":method,"args":args,"attach":kind,"bounded":matches!(kind,"terminal"|"inspection")});
    if kind == "terminal" {
        step["args"]["render_expired_retry"] = json!(true);
        if facts["inputs"]["containment_receipt_only"] == true {
            step["args"]["terminal_selection"] = json!({"render_containment":true});
        }
    }
    if matches!(kind, "terminal" | "inspection" | "complete") {
        if complete {
            call(json!({"op":"deadline"}))?;
        }
        let size = call(json!({"op":"measure","step":step}))?;
        if size["fits"] != true {
            if complete {
                return Ok(json!({"not_sent":true}));
            }
            kind = if mode == "inspect" {
                "inspect"
            } else {
                "preview"
            };
            if mode == "terminal" {
                let args = step["args"].as_object_mut().ok_or(INVALID)?;
                args.remove("render_expired_retry");
                args.remove("terminal_selection");
            }
            step["attach"] = json!(kind);
            step["bounded"] = json!(false);
        }
    }
    let mut reply = call(step)?;
    if reply["missing"] == true && !complete {
        return Ok(json!({"missing":true}));
    }
    if reply["unknown"] == true && !complete {
        reply = call(json!({"op":"legacy","method":method,"args":{"spend":false,"peek":true}}))?;
    }
    if reply["failed"] == true {
        return Ok(if matches!(kind, "terminal" | "complete") {
            json!({"lost":true})
        } else {
            json!({})
        });
    }
    decode(facts, kind, &reply["value"])
}
