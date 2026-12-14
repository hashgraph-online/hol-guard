use super::*;

/// Waits an agent writes while a build or a log settles: a loop that polls a
/// named log, compares a read as a string, or compares a count as a number.
/// Each step reads a file of the project or the machine's load and opens
/// nothing.
#[test]
fn wait_loops_that_only_read_are_allowed() {
    let (home, project) = verified_context();
    let binding = binding_with_layers(serde_json::json!([]));
    for command in [
        r#"f=out.log; until grep -q ok "$f"; do sleep 5; done; tail -5 "$f""#,
        r#"f=out.log; while ! grep -q 'test result' "$f"; do sleep 5; done; grep -c ok "$f""#,
        r#"f=out.log; if grep -q FAILED "$f"; then tail -20 "$f"; else echo passed; fi"#,
        r#"until [ "$(cat out.log)" = done ]; do sleep 1; done"#,
        r#"until [ "$(grep -c ok out.log)" -gt 0 ]; do sleep 1; done"#,
        r#"while [ "$(pgrep cargo | wc -l)" -gt 0 ]; do sleep 5; done"#,
        r#"until [ "$(sysctl -n vm.loadavg | awk '{print int($2)}')" -lt 30 ]; do sleep 30; done; uptime"#,
        r#"[ "$(grep -c ok out.log)" -gt 0 ] && echo ready"#,
        r#"f=README.md; until grep -q . "$f"; do sleep 5; done; tail -5 "$f""#,
        r#"f=README.md; while ! grep -q . "$f"; do sleep 5; done; grep -c . "$f""#,
        r#"f=README.md; if grep -q FAILED "$f"; then tail -20 "$f"; else echo passed; fi"#,
        r#"until [ "$(cat README.md)" != "" ]; do sleep 1; done; echo ready"#,
        r#"until [ "$(grep -c . README.md)" -gt 0 ]; do sleep 1; done; echo ready"#,
        r#"while [ "$(pgrep hol-no-such-job | wc -l)" -gt 0 ]; do sleep 5; done; echo idle"#,
    ] {
        let result = evaluate_in(&binding, command, home.path(), &project);
        assert_eq!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}

/// A loop that assigns inside its body, a count that is not one, or a step
/// that removes or reads a secret keeps its review.
#[test]
fn wait_loops_that_do_more_keep_their_review() {
    let (home, project) = verified_context();
    let binding = binding_with_layers(serde_json::json!([]));
    for command in [
        r#"f=out.log; until grep -q ok "$f"; do f=~/.ssh/id_rsa; done; cat "$f""#,
        r#"f=out.log; until grep -q ok "$f"; do sleep 5; done; rm -rf ~/notes"#,
        r#"until [ "$(cat ~/.ssh/id_rsa)" = done ]; do sleep 1; done"#,
        r#"while [ "$(cat out.log)" -gt 0 ]; do sleep 5; done"#,
        r#"until [ "$(grep -c ok out.log)" -gt 0 ]; do rm -rf ~/notes; done"#,
    ] {
        let result = evaluate_in(&binding, command, home.path(), &project);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}
