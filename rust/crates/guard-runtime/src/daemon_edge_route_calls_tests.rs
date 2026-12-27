use serde_json::{json, Map, Value};

use super::*;

fn payload(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

#[test]
fn routes_name_their_library_calls() {
    for (path, name) in [
        ("/v1/policy/resolve", "route.policy_resolve"),
        ("/v1/policy/claim", "route.policy_claim"),
        ("/v1/requests/bulk-allow-once", "route.bulk_allow_once"),
        ("/v1/insights/share", "route.insights_share"),
        (
            "/v1/policy/cloud-exception-requests",
            "route.cloud_exception_request_create",
        ),
        ("/v1/operations/block", "route.operation_block"),
        ("/v1/cloud-review", "route.cloud_review_update"),
        (
            "/v1/command-queue/worker/refresh",
            "route.command_queue_refresh",
        ),
        ("/v1/cloud-actions/status", "route.cloud_actions_check"),
    ] {
        assert_eq!(route(path), Some((name, Map::new())), "{path}");
    }
    // The edge answers policy writes itself.
    assert_eq!(route("/v1/policy/clear"), None);
    assert_eq!(route("/v1/policy/decisions"), None);
    let (name, args) =
        resident_route("/v1/local-clis/preview", None).unwrap_or_else(|| unreachable!());
    assert_eq!(name, "route.local_cli_post");
    assert_eq!(args["op"], "preview");
    for (path, op) in [
        ("/v1/local-clis/discover", "discover_items"),
        ("/v1/local-clis/mcp-skills", "mcp_skills"),
        ("/v1/local-clis/skills", "skills"),
        ("/v1/local-clis/apply", "apply"),
    ] {
        let (_, args) = resident_route(path, None).unwrap_or_else(|| unreachable!());
        assert_eq!(args["op"], op, "{path}");
    }
    assert_eq!(resident_route("/v1/extension-controls/preview", None), None);
    // The Codex hook bridge records its waiting hook's decision here; the
    // resident's hook worker re-reviews it, so no route may drop it.
    let (name, args) = resident_route("/v1/requests/r-3/live-decision", Some("/home/u"))
        .unwrap_or_else(|| unreachable!());
    assert_eq!(name, "hook.codex_live_decision");
    assert_eq!(args["request_id"], "r-3");
    assert_eq!(args["home_dir"], "/home/u");
    assert_eq!(route("/v1/requests/r-3/live-decision"), None);
    let (name, args) = route("/v1/requests/r-1/resume").unwrap_or_else(|| unreachable!());
    assert_eq!(name, "route.request_resume_retry");
    assert_eq!(args["request_id"], "r-1");
    // The daemon drops empty segments before it matches.
    assert_eq!(
        route("/v1//requests/r-2/resume/").map(|(_, args)| args["request_id"].clone()),
        Some(json!("r-2"))
    );
    let (name, args) = route("/v1/harnesses/codex/repair").unwrap_or_else(|| unreachable!());
    assert_eq!(name, "route.harness_action");
    assert_eq!(args["harness"], "codex");
    assert_eq!(args["action"], "repair");
    // Yanez Pulse setup runs one library call with its action.
    for action in ["enroll", "confirm", "poll", "disable", "recover"] {
        let path = format!("/v1/approval-gate/pulse/{action}");
        let (name, args) = route(&path).unwrap_or_else(|| unreachable!());
        assert_eq!(name, "route.approval_gate_pulse");
        assert_eq!(args["action"], action);
    }
    for path in [
        "/v1/approval-gate/pulse/other",
        "/v1/approval-gate/pulse/",
        "/v1/harnesses/codex",
        "/v1/policy",
        "/v1/requests/r-1/approve",
        "/v1/requests/resume",
        "/v1/requests/a/b/resume",
    ] {
        assert_eq!(route(path), None, "{path}");
    }
}

#[test]
fn the_call_receives_path_arguments_and_the_body() {
    let mut args = Map::new();
    args.insert("request_id".to_owned(), json!("r-1"));
    let body = payload(json!({"decision": {"a": 1}}));
    let mut seen = Value::Null;
    let reply = respond(args, &body, |value| {
        seen = value;
        Ok(json!({"status": 409, "body": {"claimed": false}, "no_store": false}))
    });
    assert_eq!(reply, Some((409, json!({"claimed": false}), false)));
    assert_eq!(
        seen,
        json!({"request_id": "r-1", "payload": {"decision": {"a": 1}}})
    );
}

#[test]
fn malformed_answers_and_raised_calls_close_the_connection() {
    let body = Map::new();
    for answer in [
        json!({"status": 200, "body": [], "no_store": false}),
        json!({"status": 99, "body": {}, "no_store": false}),
        json!({"status": 200, "body": {}}),
        json!(null),
    ] {
        assert_eq!(
            respond(Map::new(), &body, |_| Ok(answer.clone())),
            Some((DROPPED, Value::Null, false)),
            "{answer}"
        );
    }
    assert_eq!(
        respond(Map::new(), &body, |_| Err(CallError::Raised(Map::new()))),
        Some((DROPPED, Value::Null, false))
    );
    assert_eq!(
        respond(Map::new(), &body, |_| Err(CallError::Unavailable)),
        None
    );
    // A call that may have run is never replayed.
    assert_eq!(
        respond(Map::new(), &body, |_| Err(CallError::NoAnswer)),
        Some((DROPPED, Value::Null, false))
    );
    assert_eq!(
        respond(Map::new(), &body, |_| Ok(
            json!({"status": 200, "body": {"x": 1}, "no_store": true})
        )),
        Some((200, json!({"x": 1}), true))
    );
}

#[test]
fn daemon_handlers_run_behind_one_call() {
    for path in [
        "/v1/harness-versions/acknowledge",
        "/v1/supply-chain/workspace-assessments",
        "/v1/supply-chain/workspace-assessments/pause",
        "/v1/supply-chain/workspace-fix-proposals/p-1/apply",
        "/v1/mcp-policy/requests/r-1/decision",
    ] {
        let (name, args) = route(path).unwrap_or_else(|| unreachable!());
        assert_eq!(name, "route.handler_post", "{path}");
        assert_eq!(args["path"], path);
    }
    // The edge answers the built-in engine's routes itself.
    for path in [
        "/v1/context-assistance",
        "/v1/context-assistance/workspace-grant",
        "/v1/context-assistance/versions",
        "/v1/context-assistance/activate",
        "/v1/context-assistance/codex-lean",
        "/v1/context-assistance/codex-short-replies",
        "/v1/harness-versions",
        "/v1/supply-chain/workspace-assessments/delete",
        "/v1/supply-chain/workspace-fix-proposals/p-1",
        "/v1/mcp-policy/requests/r-1",
    ] {
        assert_eq!(route(path), None, "{path}");
    }
}

#[test]
fn repair_and_hook_removal_name_their_route() {
    for path in ["/v1/repair", "/v1/protection/remove-hooks"] {
        let (name, args) = route(path).unwrap_or_else(|| unreachable!());
        assert_eq!(name, "route.repair");
        assert_eq!(args["path"], path);
    }
}

#[test]
fn inspection_display_is_only_attached_to_existing_opted_in_success() {
    use guard_command::command_inspection_presentation as display;
    let body = json!({
        "status": "review", "minimum_action": "block",
        "classification": {"reason": "PRIVATE_REASON"},
        "command": "PRIVATE_COMMAND",
    });
    let old_request =
        json!({"command":"PRIVATE_COMMAND","cwd":"/synthetic","home_dir":"/synthetic"});
    let offer = json!({
        "schema":"guard.command-inspection-presentation.v1",
        "nonce":"0".repeat(32), "mode":"test"
    })
    .to_string();
    for (path, opt, status, wants_plan) in [
        (
            "/v1/extension-controls/inspect",
            Some(offer.as_str()),
            200,
            true,
        ),
        ("/v1/extension-controls/inspect", None, 200, false),
        ("/v1/extension-controls/inspect", Some("{}"), 200, false),
        (
            "/v1/extension-controls/inspect",
            Some(offer.as_str()),
            400,
            false,
        ),
        ("/v1/extension-controls/preview", None, 200, false),
    ] {
        let mut sent = old_request.clone();
        if let Some(opt) = opt {
            sent[display::DISPLAY_OFFER_FIELD] = json!(opt);
        }
        let mut calls = 0;
        let response = respond_extension_control_with(path, payload(sent), |args| {
            calls += 1;
            assert_eq!(args["payload"], old_request);
            assert_eq!(args["path"], path);
            Ok(json!({"status": status, "body": body, "no_store": true}))
        })
        .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(response.0, status);
        assert!(response.2);
        let mut output = response.1;
        let plan = output
            .as_object_mut()
            .unwrap()
            .remove(display::DISPLAY_PLAN_FIELD);
        assert_eq!(output, body);
        assert_eq!(plan.is_some(), wants_plan);
        if let Some(plan) = plan {
            let raw = plan.as_str().unwrap();
            assert!(!raw.contains("PRIVATE"));
            let bound: Value = serde_json::from_str(raw).unwrap();
            assert_eq!(
                bound["plan"]["plain"],
                json!(["result", "command", "action", "minimum", "reason", "policy"])
            );
        }
    }
}
