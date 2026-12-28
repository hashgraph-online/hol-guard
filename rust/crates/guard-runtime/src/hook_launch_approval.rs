//! Launch approval planning and settlement for both daemon and local queues.
use crate::runner_authority_op::{KindResult, ERR_INVALID};
use serde_json::{json, Value};
use std::collections::HashSet;

/// No second authority call is possible when planning or settlement failed.
/// Supply the refusal with the package and let the transport bind queued IDs.
pub(crate) fn outage() -> Value {
    json!({
        "patch": {"blocked":true, "approval_wait":{
            "resolved":false, "pending_request_ids":[], "items":[],
            "reason":"approval_authority_unavailable"
        }},
        "operation": {"status":"blocked"},
        "terminal": {"blocked":true, "launched":false, "launch_command":[]}
    })
}

pub(crate) fn dispatch(args: &Value) -> KindResult {
    let queued = args["request_ids"].as_array().ok_or(ERR_INVALID)?;
    let mut seen = HashSet::new();
    let ids: Vec<_> = queued
        .iter()
        .filter_map(Value::as_str)
        .filter(|id| !id.trim().is_empty() && seen.insert(*id))
        .collect();
    let eligible = !ids.is_empty()
        && ids.len() == queued.len()
        && args["complete"] == true
        && args["json"] == false
        && args["tier"] == "native-or-center";
    if !eligible {
        return Ok(
            json!({"wait":false, "patch":{"blocked":true, "approval_wait":{
                "resolved":false, "pending_request_ids":ids, "items":[]
            }}}),
        );
    }
    let Some(wait) = args.get("result") else {
        return Ok(json!({
            "wait": true,
            "snapshot": ids.len() <= crate::guard_store_approval_reads::LAUNCH_POLL_LIMIT,
            "request_ids": ids
        }));
    };
    let pending = wait["pending_request_ids"].as_array().ok_or(ERR_INVALID)?;
    let items = wait["items"].as_array().ok_or(ERR_INVALID)?;
    if wait["resolved"] == false {
        let url = args["center_url"].as_str().ok_or(ERR_INVALID)?;
        let pending = pending
            .iter()
            .map(|id| id.as_str().filter(|id| seen.remove(id)).ok_or(ERR_INVALID))
            .collect::<Result<Vec<_>, _>>()?;
        // Require a disjoint, exhaustive partition before exposing partial evidence.
        for item in items {
            let id = item["request_id"].as_str().ok_or(ERR_INVALID)?;
            if !seen.remove(id)
                || item["status"] != "resolved"
                || !matches!(item["resolution_action"].as_str(), Some("allow" | "block"))
            {
                return Err(ERR_INVALID);
            }
        }
        if pending.is_empty() || !seen.is_empty() {
            return Err(ERR_INVALID);
        }
        let hint = format!(
            "Approval is still pending in the Guard approval center at {url}. Resolve request {}.",
            pending.join(", ")
        );
        return Ok(json!({"patch":{"blocked":true,"review_hint":hint},
            "operation":{"status":"waiting_on_approval","approval_request_ids":ids}}));
    }
    // The store poll returns one row per requested ID in request order.
    // Never expose a mismatched resolved wait to downstream override selection.
    if wait["resolved"] != true || !pending.is_empty() || items.len() != ids.len() {
        return Err(ERR_INVALID);
    }
    let mut blocked = false;
    for (item, id) in items.iter().zip(ids) {
        if item["request_id"] != id || item["status"] != "resolved" {
            return Err(ERR_INVALID);
        }
        match item["resolution_action"].as_str() {
            Some("allow") => {}
            Some("block") => blocked = true,
            _ => return Err(ERR_INVALID),
        }
    }
    if blocked {
        Ok(json!({"patch":{"blocked":true},"operation":{"status":"blocked"}}))
    } else {
        Ok(json!({"patch":{"blocked":false,
            "review_hint":"Approval received. Guard is resuming the harness launch."},
            "operation":{"status":"completed"}}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn queue() -> Value {
        json!({"request_ids":["a","b"], "complete":true, "tier":"native-or-center",
            "json":false,"center_url":"http://localhost"})
    }

    #[test]
    fn only_complete_interactive_native_queues_wait() {
        assert_eq!(
            dispatch(&queue()).unwrap()["request_ids"],
            json!(["a", "b"])
        );
        for (key, value) in [
            ("json", json!(true)),
            ("complete", json!(false)),
            ("tier", json!("approval-center")),
            ("request_ids", json!([])),
            ("request_ids", json!(["a", null])),
            ("request_ids", json!(["a", "a"])),
        ] {
            let mut args = queue();
            args[key] = value;
            let result = dispatch(&args).unwrap();
            assert_eq!(result["wait"], false);
            assert_eq!(result["patch"]["blocked"], true);
            assert_eq!(result["patch"]["approval_wait"]["resolved"], false);
        }
    }

    #[test]
    fn timeout_reports_pending_but_retains_whole_operation() {
        let mut args = queue();
        args["result"] = json!({"resolved":false,"pending_request_ids":["b"],
            "items":[{"request_id":"a","status":"resolved","resolution_action":"allow"}]});
        let result = dispatch(&args).unwrap();
        assert_eq!(
            result["operation"],
            json!({"status":"waiting_on_approval","approval_request_ids":["a","b"]})
        );
        assert!(result["patch"]["review_hint"]
            .as_str()
            .unwrap()
            .ends_with("request b."));
        for id in ["b", "unrelated"] {
            args["result"]["items"][0]["request_id"] = json!(id);
            assert!(dispatch(&args).is_err());
        }
        assert_eq!(result["patch"]["blocked"], true);
    }

    #[test]
    fn resume_requires_exact_resolved_allows() {
        let mut args = queue();
        args["result"] = json!({"resolved":true,"pending_request_ids":[],"items":[
            {"request_id":"a","status":"resolved","resolution_action":"allow"},
            {"request_id":"b","status":"resolved","resolution_action":"allow"}]});
        let result = dispatch(&args).unwrap();
        assert_eq!(result["operation"]["status"], "completed");
        assert_eq!(result["patch"]["blocked"], false);
        for (field, value) in [
            ("request_id", "a"),
            ("status", "pending"),
            ("resolution_action", "unknown"),
        ] {
            let mut invalid = args.clone();
            invalid["result"]["items"][1][field] = json!(value);
            assert!(dispatch(&invalid).is_err());
        }
        args["result"]["items"][1]["resolution_action"] = json!("block");
        let denied = dispatch(&args).unwrap();
        assert_eq!(denied["operation"]["status"], "blocked");
        assert_eq!(denied["patch"]["blocked"], true);
        args["result"]["items"].as_array_mut().unwrap().pop();
        assert!(dispatch(&args).is_err());
    }
}
