use super::*;

#[test]
fn pi_retry_identity_ignores_call_id_but_binds_arguments_and_session() {
    for harness in ["pi", "omp"] {
        let mut first = envelope(
            "PreToolUse",
            serde_json::json!({
                "tool_name": "eval",
                "tool_call_id": "first-call",
                "session_id": "session-one",
                "tool_input": {"code": "1 + 1", "tool_call_id": "argument-id"}
            }),
        );
        first.harness = harness.to_owned();
        let mut retry = first.clone();
        retry.raw_payload["tool_call_id"] = serde_json::json!("retry-call");
        assert_eq!(
            request_identity(&first).unwrap().1,
            request_identity(&retry).unwrap().1
        );
        for (field, value) in [
            ("session_id", serde_json::json!("session-two")),
            (
                "tool_input",
                serde_json::json!({"code": "2 + 2", "tool_call_id": "argument-id"}),
            ),
        ] {
            let mut changed = retry.clone();
            changed.raw_payload[field] = value;
            assert_ne!(
                request_identity(&first).unwrap().1,
                request_identity(&changed).unwrap().1
            );
        }
        retry.raw_payload["tool_input"]["tool_call_id"] = serde_json::json!("different-argument");
        assert_ne!(
            request_identity(&first).unwrap().1,
            request_identity(&retry).unwrap().1
        );
    }
}

#[test]
fn pi_retry_without_session_keeps_transport_identity() {
    for harness in ["pi", "omp"] {
        for session in [serde_json::Value::Null, serde_json::json!("")] {
            let mut first = envelope(
                "PreToolUse",
                serde_json::json!({
                    "tool_name": "eval", "tool_call_id": "first-call",
                    "tool_input": {"code": "1 + 1"}
                }),
            );
            first.harness = harness.to_owned();
            if !session.is_null() {
                first.raw_payload["session_id"] = session;
            }
            let mut retry = first.clone();
            retry.raw_payload["tool_call_id"] = serde_json::json!("retry-call");
            assert_ne!(
                request_identity(&first).unwrap().1,
                request_identity(&retry).unwrap().1
            );
        }
    }
}

#[test]
fn pi_retry_identity_matches_shared_python_fixture_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../tests/fixtures/pi-retry-identity-vectors.json"
    )))
    .unwrap();
    for vector in vectors.as_array().unwrap() {
        let mut before = envelope("PreToolUse", vector["before"].clone());
        before.harness = vector["harness"].as_str().unwrap().to_owned();
        let mut after = before.clone();
        after.raw_payload = vector["after"].clone();
        assert_eq!(
            request_identity(&before).unwrap().1 == request_identity(&after).unwrap().1,
            vector["same_identity"].as_bool().unwrap(),
            "{}",
            vector["name"]
        );
    }
}

#[test]
fn execution_intent_digest_excludes_policy_refresh() {
    let first = envelope(
        "PreToolUse",
        serde_json::json!({
            "tool_name": "read",
            "tool_input": {"path": "README.md"}
        }),
    );
    let mut refreshed = first.clone();
    refreshed.policy_generation = 2;
    refreshed.policy_snapshot["generation"] = serde_json::json!(2);
    refreshed.policy_snapshot["policy_digest"] = serde_json::json!("c".repeat(64));
    refreshed.policy_snapshot["rule_digest"] = serde_json::json!("d".repeat(64));
    refreshed.policy_snapshot["runtime_identity"] = serde_json::json!("runtime-two");
    assert_eq!(
        execution_intent_digest(&first).unwrap(),
        execution_intent_digest(&refreshed).unwrap()
    );
    assert_ne!(
        request_identity(&first).unwrap().1,
        request_identity(&refreshed).unwrap().1
    );
}

#[test]
fn execution_intent_digest_binds_the_home_directory() {
    // `~` and dotfiles resolve against HOME, so a retry under another HOME is
    // another action for the native review binding anchored to this digest.
    let first = envelope(
        "PreToolUse",
        serde_json::json!({
            "tool_name": "read",
            "tool_input": {"path": "~/notes.md"}
        }),
    );
    let mut other_home = first.clone();
    other_home.source.home_dir = "/home/someone-else".to_owned();
    assert_ne!(
        execution_intent_digest(&first).unwrap(),
        execution_intent_digest(&other_home).unwrap()
    );
}

#[test]
fn execution_intent_same_session_call_id_is_harness_scoped() {
    for harness in ["pi", "omp"] {
        let mut first = envelope(
            "PreToolUse",
            serde_json::json!({
                "tool_name": "eval",
                "tool_call_id": "first-call",
                "session_id": "session-one",
                "tool_input": {"code": "1 + 1"}
            }),
        );
        first.harness = harness.to_owned();
        let mut retry = first.clone();
        retry.raw_payload["tool_call_id"] = serde_json::json!("retry-call");
        assert_eq!(
            execution_intent_digest(&first).unwrap(),
            execution_intent_digest(&retry).unwrap()
        );
    }
    // Claude Code and Codex stamp `tool_use_id` on every tool-use block, so a
    // retry of the same action carries a new one; Claude Code's `prompt_id`
    // and Codex's `turn_id` name the user turn, and the approved retry comes
    // in a later turn.
    // Cursor mints a fresh `generation_id` per attempt beside its
    // `tool_use_id`, and ZCode replaces `tool_use_id`, `toolCallId` and
    // `turnId` together. Every other root key, and every key a harness does
    // not stamp per attempt, stays in the commitment -- as does the call ID
    // of a harness whose transport Guard does not model.
    for (harness, key, retried) in [
        ("claude-code", "tool_use_id", true),
        ("claude-code", "prompt_id", true),
        ("codex", "tool_use_id", true),
        ("codex", "turn_id", true),
        ("codex", "prompt_id", false),
        ("claude-code", "turn_id", false),
        ("claude-code", "tool_call_id", false),
        ("codex", "tool_call_id", false),
        ("cursor", "tool_use_id", true),
        ("cursor", "generation_id", true),
        ("cursor", "tool_call_id", false),
        ("cursor", "prompt_id", false),
        ("zcode", "tool_use_id", true),
        ("zcode", "toolCallId", true),
        ("zcode", "turnId", true),
        ("zcode", "tool_call_id", false),
        ("gemini", "tool_use_id", false),
    ] {
        let mut first = envelope(
            "PreToolUse",
            serde_json::json!({
                "tool_name": "Bash",
                key: "first-call",
                "session_id": "session-one",
                "tool_input": {"command": "ls -la"}
            }),
        );
        first.harness = harness.to_owned();
        let mut retry = first.clone();
        retry.raw_payload[key] = serde_json::json!("retry-call");
        assert_eq!(
            execution_intent_digest(&first).unwrap() == execution_intent_digest(&retry).unwrap(),
            retried,
            "{harness} {key}"
        );
        assert_eq!(
            request_identity(&first).unwrap().1 == request_identity(&retry).unwrap().1,
            retried,
            "{harness} {key}"
        );
        if retried {
            retry.raw_payload["tool_input"]["command"] = serde_json::json!("ls -l");
            assert_ne!(
                execution_intent_digest(&first).unwrap(),
                execution_intent_digest(&retry).unwrap(),
                "{harness} reworded"
            );
            retry.raw_payload["tool_input"]["command"] = serde_json::json!("ls -la");
            retry.raw_payload["session_id"] = serde_json::json!("session-two");
            assert_ne!(
                execution_intent_digest(&first).unwrap(),
                execution_intent_digest(&retry).unwrap(),
                "{harness} another session"
            );
            retry.raw_payload["session_id"] = serde_json::json!("");
            first.raw_payload["session_id"] = serde_json::json!("");
            assert_ne!(
                execution_intent_digest(&first).unwrap(),
                execution_intent_digest(&retry).unwrap(),
                "{harness} without a session"
            );
        }
    }
}

#[test]
fn a_claude_bash_retry_with_a_reworded_description_keeps_its_identity() {
    let first = {
        let mut value = envelope(
            "PreToolUse",
            serde_json::json!({
                "tool_name": "Bash",
                "tool_use_id": "first-call",
                "session_id": "session-one",
                "tool_input": {"command": "gh run view 42", "description": "Show the run"}
            }),
        );
        value.harness = "claude-code".to_owned();
        value
    };
    let digests = |envelope: &GuardHookEnvelopeV2| {
        (
            execution_intent_digest(envelope).unwrap(),
            request_identity(envelope).unwrap().1,
            review_anchor_digest(envelope, None).unwrap(),
        )
    };
    let mut retry = first.clone();
    retry.raw_payload["tool_use_id"] = serde_json::json!("retry-call");
    retry.raw_payload["tool_input"]["description"] = serde_json::json!("Check the CI run");
    assert_eq!(digests(&first), digests(&retry));
    retry.raw_payload["tool_input"]
        .as_object_mut()
        .unwrap()
        .remove("description");
    assert_eq!(digests(&first), digests(&retry));

    // Every field that changes what runs, and the label of another tool or
    // harness, stays committed.
    for (field, value) in [
        ("command", serde_json::json!("gh run view 43")),
        ("timeout", serde_json::json!(5)),
        ("run_in_background", serde_json::json!(true)),
        ("dangerouslyDisableSandbox", serde_json::json!(true)),
        ("description", serde_json::json!({"text": "Show the run"})),
    ] {
        let mut changed = first.clone();
        changed.raw_payload["tool_input"][field] = value;
        assert_ne!(digests(&first), digests(&changed), "{field}");
    }
    for (harness, tool) in [
        ("claude-code", "Task"),
        ("codex", "Bash"),
        ("cursor", "Bash"),
    ] {
        let mut before = first.clone();
        before.harness = harness.to_owned();
        before.raw_payload["tool_name"] = serde_json::json!(tool);
        let mut after = before.clone();
        after.raw_payload["tool_input"]["description"] = serde_json::json!("Check the CI run");
        assert_ne!(digests(&before), digests(&after), "{harness} {tool}");
    }
    // Without a session the whole payload stays committed, as call ids do.
    let mut before = first.clone();
    before.raw_payload["session_id"] = serde_json::json!("");
    let mut after = before.clone();
    after.raw_payload["tool_input"]["description"] = serde_json::json!("Check the CI run");
    assert_ne!(digests(&before), digests(&after), "no session");
}

/// On Windows Claude Code runs shell commands through its `PowerShell` tool,
/// whose `description` the model rewords on each retry just as it does for
/// Bash. Committing it made every Allow once miss the retry and queue a new
/// review, forever (#9416).
#[test]
fn a_claude_powershell_retry_with_a_reworded_description_keeps_its_identity() {
    let first = {
        let mut value = envelope(
            "PreToolUse",
            serde_json::json!({
                "tool_name": "PowerShell",
                "tool_use_id": "first-call",
                "prompt_id": "first-turn",
                "session_id": "session-one",
                "tool_input": {"command": "Get-ChildItem -Force", "description": "List the folder"}
            }),
        );
        value.harness = "claude-code".to_owned();
        value
    };
    let digests = |envelope: &GuardHookEnvelopeV2| {
        (
            execution_intent_digest(envelope).unwrap(),
            request_identity(envelope).unwrap().1,
            review_anchor_digest(envelope, None).unwrap(),
        )
    };
    let mut retry = first.clone();
    retry.raw_payload["tool_use_id"] = serde_json::json!("retry-call");
    retry.raw_payload["prompt_id"] = serde_json::json!("retry-turn");
    retry.raw_payload["tool_input"]["description"] =
        serde_json::json!("Show every entry, hidden ones too");
    assert_eq!(digests(&first), digests(&retry));

    for (field, value) in [
        ("command", serde_json::json!("Get-ChildItem")),
        ("timeout", serde_json::json!(5)),
        ("run_in_background", serde_json::json!(true)),
        (
            "description",
            serde_json::json!({"text": "List the folder"}),
        ),
    ] {
        let mut changed = first.clone();
        changed.raw_payload["tool_input"][field] = value;
        assert_ne!(digests(&first), digests(&changed), "{field}");
    }
    // Another harness's PowerShell-named tool keeps its label committed, and
    // the tool name is matched exactly.
    for (harness, tool) in [("codex", "PowerShell"), ("claude-code", "powershell")] {
        let mut before = first.clone();
        before.harness = harness.to_owned();
        before.raw_payload["tool_name"] = serde_json::json!(tool);
        let mut after = before.clone();
        after.raw_payload["tool_input"]["description"] = serde_json::json!("Show every entry");
        assert_ne!(digests(&before), digests(&after), "{harness} {tool}");
    }
    let mut before = first.clone();
    before.raw_payload["session_id"] = serde_json::json!("");
    let mut after = before.clone();
    after.raw_payload["tool_input"]["description"] = serde_json::json!("Show every entry");
    assert_ne!(digests(&before), digests(&after), "no session");
}

#[test]
fn execution_intent_digest_binds_cwd_session_arguments_and_target() {
    let first = {
        let mut value = envelope(
            "PreToolUse",
            serde_json::json!({
                "tool_name": "run",
                "tool_call_id": "call-one",
                "session_id": "session-one",
                "target": "workspace-one",
                "tool_input": {"command": "deploy", "path": "one"}
            }),
        );
        value.harness = "pi".to_owned();
        value
    };
    let baseline = execution_intent_digest(&first).unwrap();
    let mut changed = first.clone();
    changed.source.cwd = Some("/different-workspace".to_owned());
    assert_ne!(baseline, execution_intent_digest(&changed).unwrap());
    let mut changed = first.clone();
    changed.raw_payload["session_id"] = serde_json::json!("session-two");
    assert_ne!(baseline, execution_intent_digest(&changed).unwrap());
    let mut changed = first.clone();
    changed.raw_payload["tool_input"]["command"] = serde_json::json!("destroy");
    assert_ne!(baseline, execution_intent_digest(&changed).unwrap());
    let mut changed = first.clone();
    changed.raw_payload["target"] = serde_json::json!("workspace-two");
    assert_ne!(baseline, execution_intent_digest(&changed).unwrap());
}

#[test]
fn execution_intent_digest_keeps_call_id_without_session() {
    for harness in ["pi", "omp"] {
        for session in [serde_json::Value::Null, serde_json::json!("")] {
            let mut first = envelope(
                "PreToolUse",
                serde_json::json!({
                    "tool_name": "eval",
                    "tool_call_id": "first-call",
                    "tool_input": {"code": "1 + 1"}
                }),
            );
            first.harness = harness.to_owned();
            first.raw_payload["session_id"] = session;
            let mut retry = first.clone();
            retry.raw_payload["tool_call_id"] = serde_json::json!("retry-call");
            assert_ne!(
                execution_intent_digest(&first).unwrap(),
                execution_intent_digest(&retry).unwrap()
            );
        }
    }
}
