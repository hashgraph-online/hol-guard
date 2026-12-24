use super::{rejudge, strictness_of, with_lookups, Read, EVALUATION_FAILED};
use crate::pretool::PathContext;
use guard_contracts::PreToolResultV1;
use serde_json::{json, Value};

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
    let command = "P=$(which python3 || which python); $P tools/a.py";
    let judged = rejudge(
        verdict(raw.0, raw.1),
        &payload(command),
        PathContext::default(),
        |payload| {
            let text = payload["tool_input"]["command"].as_str().unwrap();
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
