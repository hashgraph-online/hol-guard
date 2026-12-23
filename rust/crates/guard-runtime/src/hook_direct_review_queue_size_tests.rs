use super::*;

#[test]
fn commit_replacement_keeps_review_without_scheduling_a_duplicate() {
    let home = store_home("commit-message-review", SILENT_VECTORS);
    let guard_home = home.to_string_lossy().into_owned();
    let payload = Map::new();
    let mut binding = ask_binding();
    binding.review.blocked_request_mode = Some("safe-alternative".into());
    let context = Context {
        harness: "omp",
        payload: &payload,
        recorded_payload: &payload,
        workspace: &guard_home,
        home_dir: &guard_home,
        guard_home: &guard_home,
        binding: &binding,
        hint: None,
    };
    let result = json!({
        "reason_code": "native_command_review_required",
        "reason": guard_command::pretool::GIT_MESSAGE_FILE,
        "decision": "review",
    });
    let vectors: Value = serde_json::from_str(SILENT_VECTORS).unwrap();
    let request = vectors["scenarios"][1]["request"].clone();
    let direct = silent(
        &context,
        result.as_object().unwrap(),
        "default",
        request.clone(),
        Flags {
            ask: false,
            retry_reuses_approval: true,
            exact_action_allowable: false,
        },
        None,
    )
    .unwrap()
    .0;
    let mut inputs = guard_contracts::SilentReviewBlockInputsV1 {
        harness: "omp".into(),
        result: result.as_object().unwrap().clone(),
        setup_reason: None,
        queued: true,
        request_id: Some("r-new".into()),
        approval_url: request["approval_url"].as_str().map(str::to_owned),
        ask: false,
        retry_reuses_approval: true,
        exact_action_allowable: false,
        connector_is_local: false,
        guard_home: guard_home.clone(),
        home_dir: guard_home.clone(),
    };
    let render = |inputs: &guard_contracts::SilentReviewBlockInputsV1| {
        crate::hook_decision_review_response::silent_review_block(inputs)
            .unwrap()
            .response
    };
    for response in [direct.as_object().unwrap(), &render(&inputs)] {
        assert_eq!(response["decision"], "deny");
        assert!(response["reason"].as_str().unwrap().contains("literal -m"));
        assert!(!response.contains_key("approval_resume"));
    }
    inputs.ask = true;
    assert_eq!(render(&inputs)["approval_resume"]["request_id"], "r-new");
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn a_large_silent_reply_keeps_its_readable_wait_notification() {
    let home = store_home("review-queue-large-notification", SILENT_VECTORS);
    let guard_home = home.to_string_lossy().into_owned();
    let payload = Map::new();
    let mut binding = ask_binding();
    binding.review.blocked_request_mode = Some("safe-alternative".to_owned());
    let context = Context {
        harness: "claude-code",
        payload: &payload,
        recorded_payload: &payload,
        workspace: "/work/space",
        home_dir: "/home/user",
        guard_home: &guard_home,
        binding: &binding,
        hint: None,
    };
    let mut result = json!({"reason_code": "native_review", "reason": "", "decision": "review"});
    let (mut low, mut high) = (0, HOOK_RENDER_MAX_BYTES);
    while low + 1 < high {
        let size = (low + high) / 2;
        result["reason"] = json!("x".repeat(size));
        let safe = safe_alternative_reason_with_retry(
            result["reason"].as_str().unwrap(),
            Some("native_review"),
            Some(true),
            true,
            false,
        );
        if blocked::silent_block("claude-code", result.as_object().unwrap(), &safe).is_some() {
            low = size;
        } else {
            high = size;
        }
    }
    result["reason"] = json!("x".repeat(low));
    let vectors: Value = serde_json::from_str(SILENT_VECTORS).unwrap();
    let response = silent(
        &context,
        result.as_object().unwrap(),
        "default",
        vectors["scenarios"][1]["request"].clone(),
        Flags {
            ask: false,
            retry_reuses_approval: true,
            exact_action_allowable: false,
        },
        None,
    )
    .unwrap()
    .0;
    assert!(response
        .to_string()
        .contains("hol-guard approvals wait r-new --json"));
    assert_eq!(response["approval_resume"]["request_id"], "r-new");
    std::fs::remove_dir_all(home).unwrap();
}
