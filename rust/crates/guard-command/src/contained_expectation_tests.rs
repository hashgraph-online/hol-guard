use serde_json::{json, Value};

use super::{expectation, same_chain, workspace_chain};

fn ask(kind: &str, plan_profile: Value, command: &[&str]) -> (String, String) {
    let answer = expectation(&json!({
        "kind": kind,
        "plan_profile": plan_profile,
        "command": command,
    }))
    .expect("expectation");
    let text = |key: &str| answer[key].as_str().expect(key).to_owned();
    (text("reason"), text("profile"))
}

fn refused(input: Value) -> bool {
    expectation(&input).is_err_and(|error| error.reason_code == "contained_expectation_invalid")
}

#[test]
fn every_planner_names_its_reason_and_the_hook_profile() {
    let cases: [(&str, Value, &[&str], &str, &str); 9] = [
        (
            "inline_eval",
            json!("node-eval-readonly-v1"),
            &["node", "-e", "1"],
            "native_node_eval_readonly_containment_required",
            "node-eval-readonly-v1",
        ),
        (
            "inline_eval",
            json!("node-eval-readonly-v1"),
            &["/opt/bin/bun", "-e", "1"],
            "native_bun_eval_readonly_containment_required",
            "node-eval-readonly-v1",
        ),
        (
            "inline_eval",
            json!("python-eval-readonly-v1"),
            &["python3", "-c", "1"],
            "native_python_eval_readonly_containment_required",
            "python-eval-readonly-v1",
        ),
        (
            "node_tool",
            json!("node-build-output-v1"),
            &["vite", "build"],
            "native_node_build_output_containment_required",
            "node-build-output-v1",
        ),
        (
            "node_tool",
            json!("node-tool-readonly-v1"),
            &["tsc", "--noEmit"],
            "native_node_tool_readonly_containment_required",
            "node-tool-readonly-v1",
        ),
        (
            "git",
            Value::Null,
            &["git", "diff"],
            "native_git_readonly_containment_required",
            "git-readonly-v1",
        ),
        (
            "vitest",
            Value::Null,
            &["vitest", "run"],
            "native_vitest_readonly_containment_required",
            "vitest-readonly-v1",
        ),
        (
            "node_test",
            Value::Null,
            &["node", "--test"],
            "native_node_test_readonly_containment_required",
            "node-test-readonly-v1",
        ),
        (
            "pytest",
            Value::Null,
            &["pytest", "-q"],
            "native_pytest_readonly_containment_required",
            "pytest-readonly-v2",
        ),
    ];
    for (kind, plan_profile, command, reason, profile) in cases {
        assert_eq!(
            ask(kind, plan_profile, command),
            (reason.to_owned(), profile.to_owned()),
            "{kind} {command:?}"
        );
    }
}

#[test]
fn the_transport_search_path_is_accepted_and_ignored() {
    let answer = expectation(&json!({
        "kind": "git",
        "plan_profile": null,
        "command": ["git", "diff"],
        "search_path": "/usr/bin",
    }))
    .expect("expectation");
    assert_eq!(
        answer["reason"],
        json!("native_git_readonly_containment_required")
    );
}

#[test]
fn a_profile_the_planner_did_not_choose_is_refused() {
    assert!(refused(json!({
        "kind": "inline_eval",
        "plan_profile": "node-tool-readonly-v1",
        "command": ["node", "-e", "1"],
    })));
    assert!(refused(json!({
        "kind": "node_tool",
        "plan_profile": null,
        "command": ["tsc"],
    })));
    assert!(refused(json!({
        "kind": "git",
        "plan_profile": "git-readonly-v1",
        "command": ["git", "diff"],
    })));
    assert!(refused(json!({
        "kind": "package_test",
        "plan_profile": null,
        "command": ["npm", "test"],
    })));
}

#[test]
fn a_malformed_request_is_refused() {
    assert!(refused(json!([])));
    assert!(refused(
        json!({"kind": "git", "command": ["git"], "extra": 1})
    ));
    assert!(refused(json!({"plan_profile": null, "command": ["git"]})));
    assert!(refused(
        json!({"kind": "git", "plan_profile": 1, "command": ["git"]})
    ));
    assert!(refused(json!({"kind": "git", "plan_profile": null})));
    assert!(refused(
        json!({"kind": "git", "plan_profile": null, "command": [1]})
    ));
    assert!(refused(
        json!({"kind": "git", "plan_profile": null, "command": []})
    ));
    assert!(refused(
        json!({"kind": "git", "plan_profile": null, "command": ["git", 1]})
    ));
    assert!(!refused(
        json!({"kind": "git", "plan_profile": null, "command": ["git", "diff"]})
    ));
}

#[test]
fn the_operation_answers_through_the_contained_argv_evaluator() {
    let answer = crate::contained_argv::evaluate(
        "contained_expectation",
        &json!({"kind": "pytest", "plan_profile": null, "command": ["pytest"]}),
    )
    .expect("handled");
    assert_eq!(
        answer["value"],
        json!({
            "reason": "native_pytest_readonly_containment_required",
            "profile": "pytest-readonly-v2",
        })
    );
    let refused =
        crate::contained_argv::evaluate("contained_expectation", &json!({})).expect("handled");
    assert_eq!(
        refused["reason_code"],
        json!("contained_expectation_invalid")
    );
}

#[test]
fn a_receipt_is_bound_to_the_role_and_the_actual_planner() {
    let mut input = json!({
        "kind":"pytest", "command":["pytest"], "check":{"role":"planned","receipt":{
            "decision":"deny","policy_action":"sandbox-required",
            "reason_code":"native_pytest_readonly_containment_required",
            "required_execution_profile":"pytest-readonly-v2"
        }}
    });
    let outcome = |input: &Value| expectation(input).expect("reply")["outcome"].clone();
    assert_eq!(outcome(&input), "accept");
    input["check"]["role"] = json!("package");
    assert_eq!(outcome(&input), "retry_wrapped");
    input["check"]["receipt"]["reason_code"] =
        json!("native_package_test_readonly_containment_required");
    assert_eq!(outcome(&input), "retry_wrapped");
    input["check"]["receipt"]["required_execution_profile"] = json!("package-test-readonly-v1");
    assert_eq!(outcome(&input), "accept");
    input["check"]["receipt"]["observe_mode"] = json!(true);
    assert_eq!(outcome(&input), "reject");
    input["check"]["role"] = json!("capability");
    input["check"]["receipt"] = json!({"decision":"deny","policy_action":"sandbox-required",
        "reason_code":"native_vitest_readonly_containment_required","required_execution_profile":"vitest-readonly-v1"});
    assert_eq!(outcome(&input), "reject");
    input["kind"] = json!("node_tool");
    input["plan_profile"] = json!("node-build-output-v1");
    assert_eq!(outcome(&input), "accept");
    input["plan_profile"] = json!("node-tool-readonly-v1");
    assert_eq!(outcome(&input), "reject");
    input["check"]["receipt"] = json!({"decision":"allow","policy_action":"allow"});
    assert_eq!(outcome(&input), "accept");
    input["check"]["role"] = json!("planned");
    assert_eq!(outcome(&input), "reject");
    input["check"]["receipt"] =
        json!({"decision":"deny","policy_action":"block","approval_resume":{}});
    assert_eq!(outcome(&input), "retry_wrapped");
    for resume in [json!("r1"), Value::Null] {
        input["check"]["receipt"]["approval_resume"] = resume;
        assert_eq!(outcome(&input), "reject");
    }
    input["check"]["receipt"] = json!({"decision":"deny", "policy_action":"review"});
    assert_eq!(outcome(&input), "retry_wrapped");
    input["check"]["receipt"]["observe_mode"] = json!("false");
    assert_eq!(outcome(&input), "reject");
    input["check"]["role"] = json!("unknown");
    assert!(refused(input));
}

/// The answer a new install gives a helper question, whose default is `warn`.
#[test]
fn a_helper_question_takes_the_silent_warning_of_the_default_settings() {
    let outcome = |role: &str, receipt: Value| {
        let input = json!({"kind":"inline_eval", "plan_profile":"node-eval-readonly-v1",
            "command":["node", "-e", "1"], "check":{"role":role, "receipt":receipt}});
        expectation(&input).expect("reply")["outcome"].clone()
    };
    let warned = json!({"decision":"allow", "policy_action":"warn",
        "reason_code":"native_policy_warning"});
    let nested = json!({"permission_decision":"allow", "policy_action":"warn",
        "reason_code":"native_policy_warning"});
    assert_eq!(outcome("capability", warned.clone()), "accept");
    assert_eq!(outcome("capability", nested.clone()), "accept");
    assert_eq!(
        outcome(
            "capability",
            json!({"permission_decision":"allow", "policy_action":"allow"})
        ),
        "accept"
    );
    for base in [&warned, &nested] {
        for (field, value) in [
            ("reason_code", json!("native_command_review_required")),
            ("reason_code", Value::Null),
            ("policy_action", json!("review")),
            ("policy_action", json!("block")),
            ("policy_action", Value::Null),
            ("observe_mode", json!(true)),
            ("decision", json!("deny")),
            ("decision", json!("ask")),
            ("decision", Value::Null),
        ] {
            let mut changed = base.clone();
            changed[field] = value;
            assert_eq!(
                outcome("capability", changed.clone()),
                "reject",
                "{changed}"
            );
        }
        // The command itself still needs its own sandbox answer.
        assert_eq!(outcome("planned", base.clone()), "reject");
        assert_eq!(outcome("package", base.clone()), "reject");
    }
    for verdict in [json!("ask"), json!("deny"), Value::Null] {
        let mut changed = nested.clone();
        changed["permission_decision"] = verdict;
        assert_eq!(outcome("capability", changed), "reject");
    }
}

#[test]
fn route_distinguishes_wrapper_workspace_and_plain_answers() {
    let workspace = json!({
        "decision":"deny", "policy_action":"sandbox-required",
        "reason_code":"native_workspace_containment_required",
        "required_execution_profile":"workspace-contained-v1",
        "command_binding_digest":"a".repeat(64)
    });
    let check = |receipt: &Value, expected: &str| {
        assert_eq!(
            expectation(&json!({"route":receipt,"search_path":""})).unwrap(),
            json!({"route":expected})
        );
    };
    check(&workspace, "workspace");
    for (field, value, expected) in [
        ("command_binding_digest", json!(""), "contained"),
        ("command_binding_digest", Value::Null, "contained"),
        ("reason_code", json!("different"), "contained"),
        ("required_execution_profile", Value::Null, "other"),
        ("observe_mode", json!(true), "other"),
        ("observe_mode", json!(0), "other"),
        ("policy_action", json!("review"), "other"),
    ] {
        let mut changed = workspace.clone();
        changed[field] = value;
        check(&changed, expected);
    }
    check(&json!({"decision":"allow"}), "plain");
    check(
        &json!({"decision":"allow","policy_action":"allow"}),
        "plain",
    );
    check(
        &json!({"decision":"allow","policy_action":"review"}),
        "other",
    );
    check(&json!({"decision":"allow","observe_mode":true}), "other");
    assert!(refused(json!({"route":workspace,"check":{}})));
    assert!(refused(json!({"route":false})));
}

#[test]
fn workspace_evidence_binds_both_the_command_and_the_host_boundary() {
    use crate::pretool::{
        CONTAINED_PUBLISH_REASON, CONTAINED_WORKTREE_ADD_REASON, CONTAINED_WRITTEN_SCRIPT_REASON,
    };
    use sha2::{Digest, Sha256};
    let mut receipts = Vec::new();
    for (reason, kind) in [
        ("ordinary", "sandbox"),
        (CONTAINED_PUBLISH_REASON, "publish"),
        (CONTAINED_WORKTREE_ADD_REASON, "worktree"),
        (CONTAINED_WRITTEN_SCRIPT_REASON, "written"),
    ] {
        let current = json!({
            "decision":"deny", "policy_action":"sandbox-required",
            "reason_code":"native_workspace_containment_required",
            "required_execution_profile":"workspace-contained-v1",
            "command_binding_digest":"a",
            "reason_sha256":format!("{:x}", Sha256::digest(reason.as_bytes()))
        });
        let request = json!({"evidence":{"role":"chain","current":current}});
        assert_eq!(expectation(&request).unwrap()["evidence"], kind);
        receipts.push(current);
    }
    for first in &receipts {
        for current in &receipts {
            let request = json!({"evidence":{"role":"recheck","first":first,"current":current}});
            let expected = if first == current { "same" } else { "changed" };
            assert_eq!(expectation(&request).unwrap()["evidence"], expected);
        }
    }
    let mut partial = receipts[0].clone();
    partial["reason_sha256"] = json!(format!(
        "{:x}",
        Sha256::digest(crate::contained_entry::UNFINISHED_ENTRY_REASON.as_bytes())
    ));
    partial["command_binding_digest"] = json!("partial");
    let recheck = |first: &Value, current: &Value| {
        let request = json!({"evidence":{"role":"recheck","first":first,"current":current}});
        expectation(&request).unwrap()["evidence"].clone()
    };
    assert_eq!(recheck(&partial, &receipts[0]), "same");
    assert_eq!(recheck(&partial, &partial), "changed");
    assert_eq!(recheck(&partial, &receipts[1]), "changed");
    assert_eq!(recheck(&partial, &receipts[2]), "changed");
    // Only Windows can also step a list on the live tree, so only there does a
    // receipt that entered unproven name the private copy as its boundary.
    let mut entered = receipts[0].clone();
    entered["reason_sha256"] = json!(format!(
        "{:x}",
        Sha256::digest(crate::pretool::ENTRY_REASON_TEXT.as_bytes())
    ));
    let (kind, crossed) = if cfg!(windows) {
        ("boxed", "changed")
    } else {
        ("sandbox", "same")
    };
    for current in [&entered, &partial] {
        let request = json!({"evidence":{"role":"chain","current":current}});
        assert_eq!(expectation(&request).unwrap()["evidence"], kind);
    }
    assert_eq!(recheck(&partial, &entered), "same");
    assert_eq!(recheck(&entered, &receipts[0]), crossed);
    assert_eq!(recheck(&receipts[0], &entered), crossed);
    for bad in [
        json!({"reason":"anything"}),
        json!({"reason_sha256":"partial"}),
    ] {
        assert!(refused(json!({"evidence":{"role":"chain","current":bad}})));
    }
}

#[test]
fn host_steps_require_explicit_active_permission() {
    for (role, action, observe, expected) in [
        ("host", json!("allow"), json!(false), "allow"),
        ("host", json!("warn"), json!(false), "reject"),
        ("host", Value::Null, json!(false), "reject"),
        ("windows_reader", json!("warn"), json!(false), "allow"),
        ("windows_reader", json!("warn"), json!(true), "reject"),
        ("host", json!("allow"), json!(0), "reject"),
    ] {
        let current = json!({"decision":"allow","policy_action":action,"observe_mode":observe});
        let request = json!({"evidence":{"role":role,"current":current}});
        assert_eq!(expectation(&request).unwrap()["evidence"], expected);
    }
}

/// Claude Code and Codex state an allow only as the hook's permission decision,
/// and a new install answers every proven-safe step with the silent warning.
#[test]
fn a_host_step_takes_the_allow_an_installed_guard_really_gives() {
    let outcome = |role: &str, current: &Value| {
        let request = json!({"evidence":{"role":role,"current":current}});
        expectation(&request).unwrap()["evidence"].clone()
    };
    let nested = json!({"permission_decision":"allow", "policy_action":"warn",
        "reason_code":"native_policy_warning"});
    let stated = json!({"decision":"allow", "policy_action":"warn",
        "reason_code":"native_policy_warning"});
    let plain = json!({"permission_decision":"allow", "policy_action":"allow"});
    for role in ["host", "windows_reader"] {
        for answer in [&nested, &stated, &plain] {
            assert_eq!(outcome(role, answer), "allow", "{role} {answer}");
        }
        for (field, value) in [
            ("reason_code", json!("native_command_review_required")),
            // What Watch answers for a call an enforcing Guard would stop.
            ("reason_code", json!("native_policy_observed_floor")),
            ("reason_code", json!("watch_recording_only")),
            ("reason_code", Value::Null),
            ("policy_action", json!("review")),
            ("policy_action", json!("sandbox-required")),
            ("policy_action", json!("block")),
            ("policy_action", Value::Null),
            ("observe_mode", json!(true)),
            ("decision", json!("deny")),
            ("decision", json!("ask")),
            ("decision", Value::Null),
            ("permission_decision", json!("ask")),
            ("permission_decision", json!("deny")),
            ("permission_decision", Value::Null),
        ] {
            let mut changed = nested.clone();
            changed[field] = value;
            assert_eq!(outcome(role, &changed), "reject", "{role} {changed}");
        }
    }
}

#[test]
fn a_finished_boxed_first_answer_never_matches_the_sandbox() {
    use crate::contained_entry::UNFINISHED_ENTRY_REASON;
    let receipt = |reason: &str| {
        let value = json!({
            "decision":"deny", "policy_action":"sandbox-required",
            "reason_code":"native_workspace_containment_required",
            "required_execution_profile":"workspace-contained-v1",
            "command_binding_digest":"a",
            "reason":reason,
        });
        value.as_object().unwrap().clone()
    };
    let entered = receipt(crate::pretool::ENTRY_REASON_TEXT);
    let unfinished = receipt(UNFINISHED_ENTRY_REASON);
    let sandbox = receipt("ordinary");
    assert_eq!(workspace_chain(&sandbox), Some("sandbox"));
    assert!(same_chain(&sandbox, &unfinished));
    // The two boundaries differ only on Windows, where a list can also be
    // stepped on the live tree.
    if cfg!(windows) {
        assert_eq!(workspace_chain(&entered), Some("boxed"));
        assert!(!same_chain(&sandbox, &entered));
    }
    assert!(!same_chain(&unfinished, &entered));
    assert!(same_chain(&entered, &entered));
}
