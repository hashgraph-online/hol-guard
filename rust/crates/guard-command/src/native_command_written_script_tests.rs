use super::*;

/// A script written from a quoted heredoc and launched right after it runs the
/// program spelled in the command. It blocked outright as an evaluation
/// failure, with no approval left to give it, while the write alone and the
/// launch alone each reached review.
#[test]
fn a_script_written_from_a_heredoc_then_run_reaches_review() {
    let (home, project) = verified_context();
    let binding = binding_with_layers(serde_json::json!([]));
    for command in [
        "cat > /tmp/hg-written-check/g.py <<'PY'\nimport json\nprint(1)\nPY\npython3 /tmp/hg-written-check/g.py notes.json",
        "mkdir -p /tmp/hg-written-check && cat > /tmp/hg-written-check/r.py <<'PY' && python3 /tmp/hg-written-check/r.py\nimport json\nprint(1)\nPY",
    ] {
        let result = evaluate_in(&binding, command, home.path(), &project);
        assert_eq!(
            (result.minimum_action.as_str(), result.reason_code.as_str()),
            ("review", "native_command_review_required"),
            "{command}"
        );
    }
}

/// Inside the project the same script still runs contained, and the other
/// steps keep the review they reached before.
#[test]
fn a_written_script_in_the_project_keeps_its_containment() {
    let (home, project) = verified_context();
    let binding = binding_with_layers(serde_json::json!([]));
    let command = "cat > g.py <<'PY'\nimport json\nprint(1)\nPY\npython3 g.py";
    let result = evaluate_in(&binding, command, home.path(), &project);
    assert_ne!(result.minimum_action, "allow", "{}", result.reason_code);
    // Windows has no sandbox for this run, so a review is what it reaches.
    if cfg!(unix) {
        assert_ne!(result.minimum_action, "review", "{}", result.reason_code);
    }
    assert_ne!(
        result.reason_code, "native_command_extension_evaluation_failed",
        "{command}"
    );
    for command in [
        "cat > /tmp/hg-written-check/g.py <<'PY'\nimport json\nprint(1)\nPY\nls notes.json",
        "cat > /tmp/hg-written-check/g.py <<'PY'\nimport json\nprint(1)\nPY\nnpm test",
    ] {
        let result = evaluate_in(&binding, command, home.path(), &project);
        assert_eq!(
            result.minimum_action, "review",
            "{command}: {}",
            result.reason_code
        );
    }
}
