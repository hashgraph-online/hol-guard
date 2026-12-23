use super::{allowing_lane, deferred, evaluate, run, run_as, HookDirectRequestV1, HOME};
use crate::policy_store::policy_store_direct_lane::DirectLaneDefer;
use serde_json::json;

#[test]
fn evaluate_counts_each_answer_and_defer_under_its_harness() {
    let lane = allowing_lane("counters", json!({}));
    let mut payload = json!({
        "hook_event_name": "PreToolUse",
        "toolName": "read_file",
        "toolInput": { "file_path": "README.md" },
        "cwd": lane.workspace,
    });
    payload["hook_env"] = json!({ "HOME": HOME });
    assert_eq!(run(&lane, payload)["outcome"], "answer");
    let elsewhere = payload_elsewhere(&lane);
    // An overlay keeps the unbound directory waiting for its own publish.
    std::fs::write(lane.fixture.root.join(".hol-guard.toml"), b"").unwrap();
    assert_eq!(
        deferred(&run(&lane, elsewhere.clone())),
        DirectLaneDefer::WorkspaceUnknown.code()
    );
    assert_eq!(
        deferred(&run_as(&lane, "gemini", Some(HOME), elsewhere)),
        "direct_hook_harness_unsupported"
    );
    assert_eq!(
        lane.fixture.store.direct_evidence().counters().snapshot(),
        json!({ "by_harness": {
            "codex": { "answer": 1, "direct_lane_workspace_unknown": 1 },
            "other": { "direct_hook_harness_unsupported": 1 },
        }})
    );
}

#[test]
fn a_request_the_daemon_sends_is_not_counted_as_a_harness_direct_answer() {
    let lane = allowing_lane("counters-daemon", json!({}));
    let mut payload = json!({
        "hook_event_name": "PreToolUse",
        "toolName": "read_file",
        "toolInput": { "file_path": "README.md" },
        "cwd": lane.workspace,
    });
    payload["hook_env"] = json!({ "HOME": HOME });
    // Both the CLI bridge and the daemon ask for the worker route. Only the
    // daemon marks `via_daemon`: it records the hook as its own native route,
    // so the harness cell must not count it. The CLI's answer stays there.
    let request = |via_daemon| HookDirectRequestV1 {
        harness: "codex".to_owned(),
        guard_home: lane.fixture.root.to_str().unwrap().to_owned(),
        home_dir: Some(HOME.to_owned()),
        workspace: None,
        deadline_budget_ms: None,
        deadline_at_unix_micros: None,
        emergency_safe_only: false,
        lifecycle_only: false,
        include_worker_route: true,
        include_worker_continuation: false,
        via_daemon,
        payload: payload.clone(),
    };
    for via_daemon in [true, false] {
        let answered: serde_json::Value =
            serde_json::from_slice(&evaluate(request(via_daemon), &lane.fixture.store).unwrap())
                .unwrap();
        assert_eq!(answered["outcome"], "answer");
    }
    assert_eq!(
        lane.fixture.store.direct_evidence().counters().snapshot(),
        json!({
            "by_harness": { "codex": { "answer": 1 } },
            "via_daemon": { "codex": { "answer": 1 } },
        })
    );
}

#[test]
fn a_contained_sinks_receipt_only_question_is_not_a_harness_direct_answer() {
    let lane = allowing_lane("counters-receipt-only", json!({}));
    // The contained sink asks while it runs a call the harness hook already
    // settled. The Gauntlet route judge adds harness answers to the daemon's
    // routes, so counting this one there would report the hook twice.
    let request = |receipt_only: Option<bool>| {
        let mut payload = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "bash",
            "tool_input": { "command": "pwd" },
        });
        if let Some(flag) = receipt_only {
            payload["guard_containment_receipt_only"] = json!(flag);
        }
        HookDirectRequestV1 {
            harness: "omp".to_owned(),
            guard_home: lane.fixture.root.to_str().unwrap().to_owned(),
            home_dir: Some(HOME.to_owned()),
            workspace: None,
            deadline_budget_ms: None,
            deadline_at_unix_micros: None,
            emergency_safe_only: false,
            lifecycle_only: false,
            include_worker_route: false,
            include_worker_continuation: false,
            via_daemon: false,
            payload,
        }
    };
    let answer =
        |_: HookDirectRequestV1, _: &crate::policy_store::PolicySnapshotStore| Ok(json!({}));
    for flag in [Some(true), Some(true), Some(false), None] {
        crate::hook_direct_counters::counted(request(flag), &lane.fixture.store, answer).unwrap();
    }
    assert_eq!(
        lane.fixture.store.direct_evidence().counters().snapshot(),
        json!({
            "by_harness": { "omp": { "answer": 2 } },
            "receipt_only": { "omp": { "answer": 2 } },
        })
    );
}

fn payload_elsewhere(lane: &super::Lane) -> serde_json::Value {
    json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "pwd" },
        "cwd": lane.fixture.root.to_str().unwrap(),
    })
}
