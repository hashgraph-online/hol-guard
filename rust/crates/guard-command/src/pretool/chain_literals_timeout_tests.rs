use super::super::{rejudge, EVALUATION_FAILED};
use super::TIMED_OUT;
use crate::pretool::PathContext;
use guard_contracts::PreToolResultV1;
use serde_json::{json, Value};
use std::cell::Cell;

const RAW: &str = "git diff $(git rev-parse 'HEAD^{commit}') --stat";
/// The hash the projection writes for a Git lookup. The projection also
/// judges the other words the lookup can print (nothing, or its operand);
/// the fake allows those, so `standin` decides only the projected command.
const COMMIT_STAND_IN: &str = "0123456789abcdef0123456789abcdef01234567";

fn payload() -> Value {
    json!({"tool_name": "bash", "tool_input": {"command": RAW}})
}

fn verdict(minimum_action: &str, reason_code: &str) -> PreToolResultV1 {
    let mut result = crate::pretool::evaluate_pre_tool_envelope(
        "omp",
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": "git push"}}),
    );
    result.minimum_action = minimum_action.into();
    result.policy_action = minimum_action.into();
    result.decision = if minimum_action == "allow" {
        "allow"
    } else {
        "deny"
    }
    .into();
    result.reason_code = reason_code.into();
    result.reason = "fixture".into();
    result
}

fn command_of(payload: &Value) -> String {
    payload["tool_input"]["command"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Judge the raw command with a fake evaluator: the raw text cannot be
/// evaluated, the `git rev-parse` producer gets `producer`, the projected
/// command gets `standin`, and its other readings are allowed.
fn judge(producer: &PreToolResultV1, standin: &PreToolResultV1) -> (PreToolResultV1, usize) {
    judge_with(
        producer,
        &verdict("allow", "native_command_allowed"),
        standin,
    )
}

/// [`judge`], with the other readings of the projected command getting
/// `reading`.
fn judge_with(
    producer: &PreToolResultV1,
    reading: &PreToolResultV1,
    standin: &PreToolResultV1,
) -> (PreToolResultV1, usize) {
    let producer_checks = Cell::new(0);
    let evaluate = |payload: &Value| {
        let command = command_of(payload);
        if command == RAW {
            verdict("block", EVALUATION_FAILED)
        } else if command.starts_with("git rev-parse") {
            producer_checks.set(producer_checks.get() + 1);
            producer.clone()
        } else if command.contains(COMMIT_STAND_IN) {
            standin.clone()
        } else {
            reading.clone()
        }
    };
    let raw = evaluate(&payload());
    let context = PathContext::for_session(None, None, None);
    let result = rejudge(raw, &payload(), context, evaluate);
    (result, producer_checks.get())
}

#[test]
fn a_producer_that_ran_out_of_time_turns_the_block_into_a_timeout_review() {
    let (result, producer_checks) = judge(
        &verdict("review", TIMED_OUT),
        &verdict("allow", "native_command_allowed"),
    );
    assert_eq!(result.minimum_action, "review");
    assert_eq!(result.decision, "deny");
    assert!(!result.explicitly_benign);
    assert_eq!(result.reason_code, TIMED_OUT);
    assert_eq!(
        result.reason,
        crate::native_command_controls::TIMED_OUT_REVIEW_REASON
    );
    // The fallback reuses the producer's verdict instead of checking again.
    assert_eq!(producer_checks, 1);
}

#[test]
fn a_producer_refused_for_another_reason_keeps_the_block() {
    for producer in [
        verdict("block", "native_command_extension_disabled"),
        verdict("review", "native_command_extension_review"),
    ] {
        let (result, _) = judge(&producer, &verdict("allow", "native_command_allowed"));
        assert_eq!(result.minimum_action, "block");
        assert_eq!(result.reason_code, EVALUATION_FAILED);
    }
}

#[test]
fn a_stand_in_stronger_than_a_review_keeps_the_block() {
    for standin in [
        verdict("block", "native_command_extension_disabled"),
        verdict("require-reapproval", "native_command_git_reapproval"),
        verdict("block", EVALUATION_FAILED),
    ] {
        let (result, _) = judge(&verdict("review", TIMED_OUT), &standin);
        assert_eq!(result.minimum_action, "block");
        assert_eq!(result.reason_code, EVALUATION_FAILED);
    }
}

#[test]
fn an_allowed_producer_is_judged_as_before() {
    let (result, _) = judge(
        &verdict("allow", "native_command_allowed"),
        &verdict("warn", "native_policy_warning"),
    );
    assert_eq!(result.minimum_action, "warn");
    assert_eq!(result.reason_code, "native_policy_warning");
}

#[test]
fn an_unlaunchable_projected_containment_preserves_the_original_refusal() {
    let allowed = verdict("allow", "native_command_allowed");
    // This fixture's allowed producer reaches the real chain projection, but
    // its raw command has no workspace, and hence no containment launch proof.
    let (result, producer_checks) = judge(
        &allowed,
        &verdict(
            "sandbox-required",
            crate::pretool::workspace_contained::REASON,
        ),
    );
    assert_eq!(result, verdict("block", EVALUATION_FAILED));
    assert!(producer_checks > 0);

    // Ordinary projected Allow and Review are not containment and still hold.
    for (action, reason) in [
        ("allow", "native_command_allowed"),
        ("review", "native_command_extension_review"),
    ] {
        let projected = verdict(action, reason);
        let (result, _) = judge(&allowed, &projected);
        assert_eq!(result, projected);
    }
}

#[test]
fn another_reading_that_ran_out_of_time_also_turns_the_block_into_a_timeout_review() {
    let allowed = verdict("allow", "native_command_allowed");
    let (result, _) = judge_with(&allowed, &verdict("review", TIMED_OUT), &allowed);
    assert_eq!(result.minimum_action, "review");
    assert_eq!(result.reason_code, TIMED_OUT);
    // A reading refused for another reason keeps the block.
    let reviewed = verdict("review", "native_command_extension_review");
    let (result, _) = judge_with(&allowed, &reviewed, &allowed);
    assert_eq!(result.minimum_action, "block");
    assert_eq!(result.reason_code, EVALUATION_FAILED);
}

#[test]
fn a_timed_out_producer_keeps_the_block_when_another_reading_is_refused() {
    let allowed = verdict("allow", "native_command_allowed");
    let refused = verdict("block", "native_command_extension_disabled");
    let (result, producer_checks) = judge_with(&verdict("review", TIMED_OUT), &refused, &allowed);
    assert_eq!(result.minimum_action, "block");
    assert_eq!(result.reason_code, EVALUATION_FAILED);
    // The timed-out producer is not checked again.
    assert_eq!(producer_checks, 1);
}

#[test]
fn a_timed_out_producer_preserves_required_containment() {
    let (result, producer_checks) = judge(
        &verdict("review", TIMED_OUT),
        &verdict("sandbox-required", "fixture_sandbox_required"),
    );
    assert_eq!(result.minimum_action, "block");
    assert_eq!(result.policy_action, "block");
    assert_eq!(result.decision, "deny");
    assert_eq!(result.reason_code, EVALUATION_FAILED);
    assert_eq!(producer_checks, 1);
}

const GENERAL: &str = "native_command_review_required";
const GIT_CONTEXT: &str = "native_git_execution_context_review";

/// Judge `command`, whose raw text earns `raw` while every other text the
/// projection asks about gets `other`.
fn judge_text(command: &str, raw: &PreToolResultV1, other: &PreToolResultV1) -> PreToolResultV1 {
    let payload = json!({"tool_name": "bash", "tool_input": {"command": command}});
    let evaluate = |payload: &Value| {
        if command_of(payload) == command {
            raw.clone()
        } else {
            other.clone()
        }
    };
    rejudge(
        raw.clone(),
        &payload,
        PathContext::for_session(None, None, None),
        evaluate,
    )
}

#[test]
fn a_general_review_names_the_git_hold_that_kept_the_command_unsettled() {
    let raw = verdict("review", GENERAL);
    for command in [
        "ref=HEAD; git diff --stat $ref",
        "cd src && git log --oneline -1; ref=HEAD; git diff --stat $ref",
        RAW,
    ] {
        for hold in [
            verdict("require-reapproval", GIT_CONTEXT),
            verdict("review", "native_git_helper_context_review"),
            verdict("review", TIMED_OUT),
        ] {
            let result = judge_text(command, &raw, &hold);
            assert_eq!(result.reason_code, hold.reason_code, "{command}");
            // Only the reason changes: the command is still held.
            assert_eq!(result.minimum_action, "review", "{command}");
            assert_eq!(result.decision, "deny", "{command}");
            assert!(!result.explicitly_benign, "{command}");
        }
    }
}

#[test]
fn a_review_with_its_own_cause_keeps_its_reason_beside_a_git_hold() {
    let hold = verdict("require-reapproval", GIT_CONTEXT);
    for command in ["ref=HEAD; git diff --stat $ref", RAW] {
        for reason in [
            "native_command_extension_review",
            "native_sensitive_access_review",
        ] {
            let result = judge_text(command, &verdict("review", reason), &hold);
            assert_eq!(result.reason_code, reason, "{command}");
        }
        // Any other review of the written-out command leaves the general one.
        let other = verdict("review", "native_command_extension_review");
        let result = judge_text(command, &verdict("review", GENERAL), &other);
        assert_eq!(result.reason_code, GENERAL, "{command}");
        // A block stays a block.
        let block = verdict("block", "native_destructive_command");
        let result = judge_text(command, &block, &hold);
        assert_eq!(result.minimum_action, "block", "{command}");
    }
}

/// A loop is unrolled before its substitutions are projected, so the stand-in
/// has to be built from the unrolled text as well. Built from the loop as
/// written, it held nothing, and a count Guard allows was blocked for good
/// whenever the machine was busy.
#[test]
fn a_producer_in_a_loop_that_ran_out_of_time_is_a_timeout_review_too() {
    let failed = verdict("block", EVALUATION_FAILED);
    let allowed = verdict("allow", "native_command_allowed");
    let refused = verdict("review", "native_command_extension_review");
    for (command, producer) in [
        (
            "for f in README.md; do n=$(wc -l < $f | tr -d '\\n'); echo \"$f: $n\"; done",
            "wc -l",
        ),
        (
            "for f in a.md b.md; do n=$(wc -l < $f); echo \"$f: $n\"; done",
            "wc -l",
        ),
    ] {
        let payload = json!({"tool_name": "bash", "tool_input": {"command": command}});
        let judge = |producing: &PreToolResultV1, rest: &PreToolResultV1| {
            rejudge(
                failed.clone(),
                &payload,
                PathContext::for_session(None, None, None),
                |payload: &Value| {
                    let asked = command_of(payload);
                    if asked == command {
                        failed.clone()
                    // The written-out loop starts with the producer as well.
                    } else if asked.starts_with(producer) && !asked.contains("echo") {
                        producing.clone()
                    } else {
                        rest.clone()
                    }
                },
            )
        };
        let late = verdict("review", TIMED_OUT);
        assert_eq!(
            judge(&allowed, &allowed).minimum_action,
            "allow",
            "{command}"
        );
        let result = judge(&late, &allowed);
        assert_eq!(result.minimum_action, "review", "{command}");
        assert_eq!(result.reason_code, TIMED_OUT, "{command}");
        // A producer refused for its own sake, or a loop that is refused with
        // the producer standing in, keeps the block.
        for (producing, rest) in [
            (&refused, &allowed),
            (&late, &verdict("block", "native_destructive_command")),
            (&late, &verdict("require-reapproval", GIT_CONTEXT)),
        ] {
            assert_eq!(judge(producing, rest), failed, "{command}");
        }
    }
}

/// However little time the hook has, a diff whose checks could not finish is
/// reported as one that ran out of time, so the hook tries it again. A plain
/// review would be taken as the final answer.
#[cfg(unix)]
#[test]
fn a_diff_whose_time_ran_out_never_ends_as_a_plain_review() {
    use std::time::{Duration, Instant};

    let base = std::env::temp_dir().join(format!("guard-late-diff-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (home, repo) = (base.join("home"), base.join("repo"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("notes.txt"), "one\n").unwrap();
    for args in [
        &["init", "-q"][..],
        &["add", "notes.txt"],
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "first",
        ],
    ] {
        let done = std::process::Command::new("git")
            .args(args)
            .current_dir(&repo)
            .env("HOME", &home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .unwrap();
        assert!(done.success(), "{args:?}");
    }
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: ["HOME", "PATH", "GIT_CONFIG_NOSYSTEM"]
            .map(str::to_owned)
            .to_vec(),
        environment_digest: "0".repeat(64),
        home: home.to_str().map(str::to_owned),
        git_config_no_system: true,
        ..Default::default()
    };
    let judged = |deadline| {
        crate::pretool::generic::evaluate_pre_tool_envelope_with_execution_context(
            "omp",
            "PreToolUse",
            &payload(),
            None,
            deadline,
            PathContext::for_session(home.to_str(), repo.to_str(), Some(&environment)),
            Some(&environment),
        )
    };
    let settled = judged(None);
    let mut late = 0;
    for left in (200..1_000).step_by(20) {
        let result = judged(Some(Instant::now() + Duration::from_millis(left)));
        if result.reason_code == settled.reason_code {
            continue;
        }
        late += 1;
        assert_ne!(
            result.reason_code, "native_command_review_required",
            "{left} ms: {}",
            result.reason
        );
    }
    let _ = std::fs::remove_dir_all(&base);
    assert_ne!(settled.reason_code, "native_command_review_required");
    assert!(late > 0);
}
