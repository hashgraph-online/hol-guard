use super::{rejudge, strictness_of, with_lookups, Read, EVALUATION_FAILED, LEFT_BY_A_LATE_CHECK};
use crate::pretool::PathContext;
use guard_contracts::PreToolResultV1;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

#[test]
fn a_lookup_reads_as_the_name_it_looks_up() {
    for (text, named) in [
        ("N=$(command -v node); $N a.mjs", "N=node; $N a.mjs"),
        ("$(which rm) -rf out", "rm -rf out"),
        ("\"$(which rm)\" -rf out", "\"rm\" -rf out"),
        ("`which node` a.mjs", "node a.mjs"),
        ("N=$(whence -p node)", "N=node"),
        ("N=$(type -P node)", "N=node"),
        ("N=$( command  -v node 2>/dev/null )", "N=node"),
        ("N=$(command -v node 2> /dev/null || true)", "N=node"),
        ("N=$(which g++-14)", "N=g++-14"),
        ("echo $HOME; $(which node) a", "echo $HOME; node a"),
    ] {
        assert_eq!(
            with_lookups(text, Read::First).as_deref(),
            Some(named),
            "{text}"
        );
    }
    assert_eq!(
        with_lookups("$(which x) rm out", Read::Absent).as_deref(),
        Some("env rm out")
    );
}

#[test]
fn anything_beside_the_lookup_keeps_its_own_reading() {
    for text in [
        "$(which node; rm -rf out)",
        "$(which node | head -1)",
        "$(which node || which nodejs || which deno)",
        "$(which node || cat name)",
        "$(which -a node)",
        "$(which $name)",
        "$(command node)",
        "$(cat node)",
        "$(which node > out)",
        "$(which $(cat name))",
        "$(which node",
        "\\$(which node)",
        "which node",
    ] {
        assert_eq!(with_lookups(text, Read::First), None, "{text}");
    }
    let many = "$(which a) ".repeat(super::MAX_LOOKUPS + 1);
    assert_eq!(with_lookups(&many, Read::First), None);
}

#[test]
fn a_fallback_and_a_quoted_lookup_have_their_own_readings() {
    let text = "P=$(which python3 || command -v python); $P a.py";
    for (read, wanted) in [
        (Read::First, "P=python3; $P a.py"),
        (Read::Fallback, "P=python; $P a.py"),
        (Read::Absent, "P=env; $P a.py"),
    ] {
        assert_eq!(with_lookups(text, read).as_deref(), Some(wanted));
    }
    assert_eq!(with_lookups(text, Read::Unquoted), None);
    assert_eq!(
        with_lookups("\"$(which node)\" a.mjs \"$x\"", Read::Unquoted).as_deref(),
        Some("$(which node) a.mjs \"$x\"")
    );
    // Quotes that hold more than the lookup stay.
    assert_eq!(with_lookups("\"$(which node) a\"", Read::Unquoted), None);
}

#[test]
fn the_stricter_of_two_programs_is_the_answer() {
    let general = "native_command_review_required";
    let ordered = [
        ("allow", "native_exact_safe_command"),
        ("sandbox-required", "native_workspace_containment_required"),
        ("review", general),
        ("review", "native_sensitive_file_access"),
        ("require-reapproval", general),
    ];
    for pair in ordered.windows(2) {
        let [weaker, stricter] = pair else { continue };
        assert!(
            strictness_of(weaker.0, weaker.1) < strictness_of(stricter.0, stricter.1),
            "{weaker:?} {stricter:?}"
        );
    }
}

const GENERAL: &str = "native_command_review_required";
const SENSITIVE: &str = "native_sensitive_file_access";
const CONTAINED: &str = "native_workspace_containment_required";

fn payload(command: &str) -> Value {
    json!({"tool_name": "Bash", "tool_input": {"command": command}})
}

/// Any verdict at all, given the action and the reason a test needs.
fn verdict(action: &str, reason: &str) -> PreToolResultV1 {
    let mut result = crate::pretool::evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &payload("true"),
        None,
        None,
        None,
        None,
    );
    result.minimum_action = action.into();
    result.policy_action = action.into();
    result.reason_code = reason.into();
    result
}

/// The answer for a lookup that may find `python3` or `python`, when the raw
/// text and each named program have the given verdicts.
fn settled(raw: (&str, &str), first: (&str, &str), fallback: (&str, &str)) -> (String, String) {
    settled_by(None, raw, first, fallback)
}

fn settled_by(
    deadline: Option<Instant>,
    raw: (&str, &str),
    first: (&str, &str),
    fallback: (&str, &str),
) -> (String, String) {
    settled_after(deadline, "", raw, first, fallback)
}

/// Like [`settled_by`], where the time runs out during the judgement of the
/// text that starts with `slow`.
fn settled_after(
    deadline: Option<Instant>,
    slow: &str,
    raw: (&str, &str),
    first: (&str, &str),
    fallback: (&str, &str),
) -> (String, String) {
    let command = "P=$(which python3 || which python); $P tools/a.py";
    let judged = rejudge(
        verdict(raw.0, raw.1),
        &payload(command),
        PathContext::default(),
        deadline,
        |payload| {
            let text = payload["tool_input"]["command"].as_str().unwrap();
            if let Some(limit) = deadline.filter(|_| !slow.is_empty() && text.starts_with(slow)) {
                std::thread::sleep(limit.saturating_duration_since(Instant::now()));
            }
            let (action, reason) = match text {
                "P=python3; $P tools/a.py" => first,
                "P=python; $P tools/a.py" => fallback,
                _ => ("block", EVALUATION_FAILED),
            };
            verdict(action, reason)
        },
    );
    (judged.minimum_action, judged.reason_code)
}

#[test]
fn a_sandboxed_program_beside_one_that_asks_keeps_the_refusal() {
    let refused = ("block", EVALUATION_FAILED);
    let contained = ("sandbox-required", CONTAINED);
    for asks in [
        ("review", GENERAL),
        ("review", SENSITIVE),
        ("require-reapproval", GENERAL),
    ] {
        for (first, fallback) in [(asks, contained), (contained, asks)] {
            assert_eq!(
                settled(refused, first, fallback),
                (refused.0.into(), refused.1.into()),
                "{first:?} {fallback:?}"
            );
        }
        assert_eq!(
            settled(refused, asks, asks),
            (asks.0.into(), asks.1.into()),
            "{asks:?}"
        );
    }
}

/// The program sits in a name, so the launcher cannot rebuild the command and
/// no spelling of the lookup has a review of its own.
#[test]
fn a_program_judged_after_the_time_ran_out_asks_to_run_again() {
    let refused = ("block", EVALUATION_FAILED);
    let contained = ("sandbox-required", CONTAINED);
    let spent = || Some(Instant::now());
    for left in LEFT_BY_A_LATE_CHECK {
        for (first, fallback) in [(("review", left), contained), (contained, ("review", left))] {
            assert_eq!(
                settled_by(spent(), refused, first, fallback),
                ("review".into(), LEFT_BY_A_LATE_CHECK[0].into()),
                "{left}"
            );
            // With time left both answers are final.
            let ample = Instant::now() + Duration::from_secs(600);
            assert_eq!(
                settled_by(Some(ample), refused, first, fallback),
                (refused.0.into(), refused.1.into()),
                "{left}"
            );
        }
    }
    // A question or a sandbox with a cause of its own is no late check.
    let other = ("sandbox-required", "native_other_containment_required");
    for (first, fallback) in [
        (contained, ("review", SENSITIVE)),
        (contained, ("require-reapproval", GENERAL)),
        (contained, ("block", EVALUATION_FAILED)),
        (other, ("review", GENERAL)),
    ] {
        assert_eq!(
            settled_by(spent(), refused, first, fallback),
            (refused.0.into(), refused.1.into()),
            "{first:?} {fallback:?}"
        );
    }
    let stop = ("block", "native_stop");
    assert_eq!(
        settled_by(spent(), refused, contained, stop),
        (stop.0.into(), stop.1.into())
    );
}

/// Only the judgement of the program that asks counts. One reached in time is
/// final, so the refusal holds although a later judgement used up the time.
#[test]
fn a_question_reached_in_time_keeps_the_refusal() {
    let refused = ("block", EVALUATION_FAILED);
    let contained = ("sandbox-required", CONTAINED);
    let asks = ("review", GENERAL);
    let late = ("review", LEFT_BY_A_LATE_CHECK[0]);
    // What is built once per process is built before the clock starts.
    settled_after(None, "", refused, asks, contained);
    for (slow, first, fallback, answer) in [
        ("P=env;", asks, contained, refused),
        ("P=env;", contained, asks, refused),
        ("P=python;", asks, contained, refused),
        ("P=python;", contained, asks, late),
        ("P=python3;", asks, contained, late),
    ] {
        let soon = Instant::now() + Duration::from_millis(2_500);
        assert_eq!(
            settled_after(Some(soon), slow, refused, first, fallback),
            (answer.0.into(), answer.1.into()),
            "{slow} {first:?} {fallback:?}"
        );
    }
}

#[test]
fn a_lookup_with_no_fallback_is_judged_once() {
    let calls = std::cell::Cell::new(0);
    let judged = rejudge(
        verdict("block", EVALUATION_FAILED),
        &payload("N=$(which node); $N tools/a.mjs"),
        PathContext::default(),
        None,
        |payload| match payload["tool_input"]["command"].as_str().unwrap() {
            "N=node; $N tools/a.mjs" => {
                calls.set(calls.get() + 1);
                // A second look at the same text, taken too late to finish.
                match calls.get() {
                    1 => verdict("sandbox-required", CONTAINED),
                    _ => verdict("review", LEFT_BY_A_LATE_CHECK[0]),
                }
            }
            _ => verdict("block", EVALUATION_FAILED),
        },
    );
    assert_eq!(calls.get(), 1);
    assert_eq!(
        (judged.minimum_action, judged.reason_code),
        ("review".into(), GENERAL.into())
    );
}

#[test]
fn a_sandboxed_program_kept_in_a_name_is_reviewed() {
    let refused = ("block", EVALUATION_FAILED);
    let contained = ("sandbox-required", CONTAINED);
    assert_eq!(
        settled(refused, contained, contained),
        ("review".into(), GENERAL.into())
    );
    // Only the workspace sandbox stands in for that review.
    let other = ("sandbox-required", "native_other_containment_required");
    assert_eq!(
        settled(refused, other, other),
        (refused.0.into(), refused.1.into())
    );
}

/// Without its quotes the lookup is stopped for a reason of its own.
#[test]
fn a_stop_on_the_unquoted_lookup_keeps_the_refusal() {
    let unquoted = |action: &str, reason: &str| {
        rejudge(
            verdict("block", EVALUATION_FAILED),
            &payload("\"$(which python3)\" tools/a.py"),
            PathContext::default(),
            None,
            |payload| match payload["tool_input"]["command"].as_str().unwrap() {
                "$(which python3) tools/a.py" => verdict(action, reason),
                "\"python3\" tools/a.py" => verdict("sandbox-required", CONTAINED),
                _ => verdict("block", EVALUATION_FAILED),
            },
        )
        .minimum_action
    };
    assert_eq!(unquoted("review", GENERAL), "review");
    assert_eq!(unquoted("block", "native_stop"), "block");
    assert_eq!(unquoted("block", EVALUATION_FAILED), "review");
}

#[test]
fn a_review_takes_the_stricter_answer_of_a_named_program() {
    let general = ("review", GENERAL);
    let sensitive = ("review", SENSITIVE);
    let fresh = ("require-reapproval", GENERAL);
    for (raw, first, fallback, wanted) in [
        (general, fresh, general, fresh),
        (general, general, fresh, fresh),
        (general, sensitive, general, sensitive),
        (general, fresh, ("block", EVALUATION_FAILED), fresh),
        // Nothing the named programs say makes a review weaker.
        (general, ("allow", GENERAL), ("allow", GENERAL), general),
        (general, ("sandbox-required", CONTAINED), general, general),
        (sensitive, general, general, sensitive),
        (fresh, sensitive, general, fresh),
    ] {
        assert_eq!(
            settled(raw, first, fallback),
            (wanted.0.into(), wanted.1.into()),
            "{raw:?} {first:?} {fallback:?}"
        );
    }
}
