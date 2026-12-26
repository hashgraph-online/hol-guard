#[test]
fn legacy_replay_requires_the_same_offer_binding() {
    use serde_json::json;
    let offer = json!({
        "correlation_id": "gcr_00000000-0000-4000-8000-000000000001",
        "harness": "codex", "contract_version": "guard.harness-continuation.v2",
        "capability": "session-resume", "opaque_target_id": "old-target",
        "original_hook_attached": false, "wait_deadline": null,
    });
    let deadline = json!("2026-10-29T03:15:00+02:00");
    let expected = super::frozen_offer(&offer, &deadline);
    let mut args = json!({
        "offer": offer, "frozen_deadline": deadline,
        "offer_hash": super::offer_hash(&expected, false).unwrap(),
    });
    let selected = super::legacy_frozen_offer(&args).unwrap();
    assert_eq!(selected["capability"], "suspended-response");
    assert_eq!(selected["original_hook_attached"], true);
    assert!(selected["opaque_target_id"].is_null());
    assert_eq!(selected["wait_deadline"], deadline);
    args["offer"]["correlation_id"] = json!("gcr_00000000-0000-4000-8000-000000000002");
    assert!(super::legacy_frozen_offer(&args).is_err());
}

#[test]
fn pinned_python_projection_vectors() {
    let document: serde_json::Value = serde_json::from_str(include_str!(
        "../tests/fixtures/continuation_authority_vectors.json"
    ))
    .unwrap();
    for (index, case) in document["cases"].as_array().unwrap().iter().enumerate() {
        assert_eq!(
            super::evaluate(&case["args"]).unwrap(),
            case["expected"],
            "vector {index}"
        );
    }
}

#[test]
fn only_a_live_attached_hook_can_suspend_and_headless_never_resumes_a_session() {
    use serde_json::json;
    let mut args = json!({
        "correlation_id":"gcr_018f0a0a-1234-7abc-8def-0123456789ab",
        "harness":"codex", "original_hook_attached":true,
        "now":"2026-08-24T00:00:00Z", "wait_deadline":"2026-08-24T00:00:30Z",
    });
    let live = super::offer(&args).unwrap();
    assert_eq!(live["offer"]["capability"], "suspended-response");
    assert_eq!(live["offer"]["original_hook_attached"], true);
    for harness in ["pi", "omp", "oh-my-pi", "grok", "openclaw", "hermes"] {
        args["harness"] = json!(harness);
        let retry = super::offer(&args).unwrap();
        assert_eq!(retry["offer"]["capability"], "retry-only");
        assert_eq!(retry["offer"]["original_hook_attached"], false);
        assert!(retry["offer"]["wait_deadline"].is_null());
    }
    args["harness"] = json!("codex");
    args["now"] = args["wait_deadline"].clone();
    assert_eq!(
        super::offer(&args).unwrap()["offer"]["capability"],
        "retry-only"
    );
    args["original_hook_attached"] = json!(false);
    args["session_target_verified"] = json!(true);
    args["opaque_target_id"] = json!("target-session-01");
    args["headless"] = json!(true);
    let headless = super::offer(&args).unwrap();
    assert_eq!(headless["offer"]["capability"], "retry-only");
    assert!(headless["offer"]["opaque_target_id"].is_null());
    args["headless"] = json!(false);
    assert_eq!(
        super::offer(&args).unwrap()["offer"]["capability"],
        "session-resume"
    );
}

#[test]
fn independent_attempts_bind_unique_evidence_before_dispatch() {
    use serde_json::json;
    let mut args = json!({
        "op":"dispatch", "attached_hook_waits":true, "action":"allow_once",
        "now":"2026-08-24T00:00:00Z",
        "offer":{
            "contract_version":"guard.harness-continuation.v2",
            "correlation_id":"gcr_018f0a0a-1234-7abc-8def-0123456789ab",
            "harness":"pi","original_hook_attached":false,"capability":"retry-only"
        }
    });
    let first = super::application::project(&args).unwrap();
    let second = super::application::project(&args).unwrap();
    assert_eq!(first["result"]["status"], "manual_retry_required");
    assert_ne!(
        first["result"]["evidence_id"],
        second["result"]["evidence_id"]
    );
    for reason in ["cancelled", "timeout", "adapter_error", "unavailable"] {
        assert_eq!(first[reason]["completed_at"], args["now"]);
        assert_eq!(first[reason]["evidence_id"], first["result"]["evidence_id"]);
    }
    args["offer"]["correlation_id"] = json!("command-job-raw-id");
    assert!(super::application::project(&args).unwrap()["error"]
        .as_str()
        .unwrap()
        .contains("correlation_id"));
}

#[test]
fn late_attachment_replays_only_exact_terminal_bindings() {
    use serde_json::{json, Value};
    let id = "gcr_018f0a0a-1234-7abc-8def-0123456789ab";
    let retry =
        super::offer(&json!({"correlation_id":id,"harness":"codex"})).unwrap()["offer"].clone();
    let snapshot = json!({"correlationId":id,"capability":"retry-only","hookAttached":false,
        "opaqueTargetId":null,"waitDeadline":null});
    let deadline = json!("2026-08-24T12:01:00+00:00");
    let live = super::frozen_offer(&retry, &deadline);
    for (action, status) in [("allow_once", "resumed"), ("block", "blocked_not_resumed")] {
        let now = "2026-08-24T12:00:00+00:00";
        let result = json!({"status":status,"correlation_id":id,"capability":"suspended-response",
            "completed_at":now,"evidence_id":"evidence-live","reason":"completed"});
        let projected = super::finalize_for_store(&json!({"request_id":"live","offer":live,
            "result":result,"action":action,"now":now}))
        .unwrap();
        let mut prior = projected["finalization"]["resume_update"].clone();
        prior["harness"] = json!("codex");
        let args = json!({"prior":prior,"offer":retry,"snapshot_source":snapshot.to_string(),"action":action});
        let replay = super::replay_plan(&args).unwrap();
        assert_eq!(replay["frozen_offer"], live);
        assert_eq!(replay["result"]["evidence_id"], "evidence-live");
        for (path, value) in [
            (
                "/prior/continuation_evidence/0/waitDeadline",
                json!("2026-08-24T12:01:01+00:00"),
            ),
            ("/prior/continuation_evidence/0/waitDeadline", Value::Null),
            (
                "/prior/continuation_evidence/0/correlationId",
                json!("different"),
            ),
            ("/prior/continuation_evidence/0/status", json!("waiting")),
            ("/prior/continuation_offer_hash", json!("different")),
            ("/offer/correlation_id", json!("different")),
            (
                "/action",
                json!(if action == "block" {
                    "allow_once"
                } else {
                    "block"
                }),
            ),
            ("/snapshot_source", json!("{}")),
        ] {
            let mut wrong = args.clone();
            *wrong.pointer_mut(path).unwrap() = value;
            assert!(
                super::replay_plan(&wrong).unwrap()["result"].is_null(),
                "{path}"
            );
        }
    }
}

#[test]
fn claude_code_review_does_not_inherit_codex_continuation() {
    use serde_json::json;

    let now = "2026-10-29T01:00:00+00:00";
    for attached in [false, true] {
        let facts = json!({
            "harness": "claude-code",
            "original_hook_attached": attached,
            "wait_deadline": "2026-10-29T01:01:00+00:00",
            "now": now,
            "session_target_verified": true,
            "opaque_target_id": "example-session",
        });
        let args = json!({"request_id": "example-review", "facts": facts});
        let offer = super::request_offer(&args).unwrap()["offer"].clone();
        let fields = super::public::public_offer(&args).unwrap();
        assert_eq!(fields["capability"], "unsupported");
        assert_eq!(fields["hookAttached"], false);
        assert!(fields["waitDeadline"].is_null());
        assert!(fields["opaqueTargetId"].is_null());

        for (action, cancelled, status, reason) in [
            ("allow_once", false, "unsupported", "harness_unsupported"),
            ("allow_once", true, "failed", "continuation_cancelled"),
            ("block", false, "blocked_not_resumed", "decision_blocked"),
        ] {
            let decision = json!({
                "offer": offer, "action": action, "cancelled": cancelled, "now": now,
                "evidence_id": "example-evidence",
            });
            let result = super::coordinate_store(&decision).unwrap();
            assert_eq!(result["result"]["status"], status);
            assert_eq!(result["result"]["reason"], reason);
        }
    }
}
