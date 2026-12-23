use super::rewrite;

#[test]
fn a_substitution_that_reads_one_file_is_spelled_as_a_pipe() {
    for (raw, spelled) in [
        (
            r#"echo "lines: $(wc -l < out.log)""#,
            r#"echo "lines: $(cat out.log | wc -l)""#,
        ),
        (
            r#"n=$(wc -l <out.log); echo "$n""#,
            r#"n=$(cat out.log | wc -l); echo "$n""#,
        ),
        (
            r#"[ "$(wc -l < out.log)" -gt 0 ]"#,
            r#"[ "$(cat out.log | wc -l)" -gt 0 ]"#,
        ),
        (r#"echo "$(< out.log)""#, r#"echo "$(cat out.log)""#),
        (r#"x=$(<out.log)"#, r#"x=$(cat out.log)"#),
        (
            r#"echo "$(wc -l 0< out.log)""#,
            r#"echo "$(cat out.log | wc -l)""#,
        ),
        (
            r#"echo "$(grep -c 'ok now' < logs/build.log)""#,
            r#"echo "$(cat logs/build.log | grep -c 'ok now')""#,
        ),
        (
            r#"a=$(wc -l < a.log); b=$(wc -l < b.log); echo "$a $b""#,
            r#"a=$(cat a.log | wc -l); b=$(cat b.log | wc -l); echo "$a $b""#,
        ),
        (
            r#"echo "$(bash < script.sh)""#,
            r#"echo "$(cat script.sh | bash)""#,
        ),
        (
            r#"echo "$(cat < ~/.ssh/id_rsa)""#,
            r#"echo "$(cat ~/.ssh/id_rsa | cat)""#,
        ),
        (
            r#"echo "$(date) $(wc -l < out.log)""#,
            r#"echo "$(date) $(cat out.log | wc -l)""#,
        ),
        // A quoted target is the same literal file.
        (
            r#"echo "$(wc -l < "out.log")""#,
            r#"echo "$(cat "out.log" | wc -l)""#,
        ),
    ] {
        assert_eq!(rewrite(raw).as_deref(), Some(spelled), "{raw}");
    }
}

#[test]
fn other_shapes_keep_the_text_as_sent() {
    for raw in [
        // No redirect inside a substitution.
        r#"echo "$(wc -l out.log)""#,
        r#"wc -l < out.log"#,
        // Separators, pipes and groups inside the body.
        r#"echo "$(cd /tmp; wc -l < out.log)""#,
        r#"echo "$(sort < out.log | uniq -c)""#,
        r#"echo "$(wc -l < out.log && date)""#,
        r#"echo "$(wc -l < out.log > copy.log)""#,
        r#"echo "$({ wc -l; } < out.log)""#,
        // Other redirect forms.
        r#"echo "$(cat <<EOF)""#,
        r#"echo "$(cat <&3)""#,
        r#"echo "$(cat <> out.log)""#,
        r#"echo "$(wc -l < <(ls))""#,
        r#"echo "$(wc -l 2< out.log)""#,
        r#"echo "$(wc -l x< out.log)""#,
        r#"echo "$(wc -l < a.log < b.log)""#,
        r#"echo "$(< out.log wc -l)""#,
        // Targets the shell would expand or that read as options.
        r#"echo "$(wc -l < $LOG)""#,
        r#"echo "$(wc -l < *.log)""#,
        r#"echo "$(wc -l < -x)""#,
        // Nested or arithmetic substitutions, backticks, escapes.
        r#"echo "$(wc -l < $(ls))""#,
        r#"echo "$((1 + 2)) $(wc -l < out.log)""#,
        r#"echo `wc -l < out.log`"#,
        r#"echo "$(grep \x < out.log)""#,
        // A negated body.
        r#"echo "$(! grep -q ok < out.log)""#,
        // Unbalanced quoting.
        r#"echo "$(wc -l < out.log)"#,
        r#"echo "$(grep 'x < out.log)""#,
    ] {
        assert_eq!(rewrite(raw), None, "{raw}");
    }
}

#[test]
fn single_quoted_text_is_never_read_as_a_substitution() {
    assert_eq!(rewrite(r#"echo '$(wc -l < out.log)'"#), None);
    assert_eq!(
        rewrite(r#"echo '$(x < y)' "$(wc -l < out.log)""#).as_deref(),
        Some(r#"echo '$(x < y)' "$(cat out.log | wc -l)""#)
    );
}

#[test]
fn a_redirect_projection_keeps_required_containment_without_raw_launch_proof() {
    use std::cell::Cell;

    let payload = serde_json::json!({
        "tool_name": "Bash",
        "tool_input": {
            "command": r#"for f in a b; do echo "$(wc -l < out.log)"; echo "$?"; done"#
        }
    });
    let mut raw = super::super::omp_bash_cwd_missing("omp", "PreToolUse");
    raw.reason_code = "native_command_extension_evaluation_failed".into();
    assert_eq!(raw.minimum_action, "block");
    for action in ["sandbox-required", "allow", "review", "block"] {
        let called = Cell::new(false);
        let mut projected = raw.clone();
        projected.minimum_action = action.into();
        projected.policy_action = action.into();
        projected.decision = if action == "allow" {
            "allow".into()
        } else {
            "deny".into()
        };
        projected.reason_code = if action == "sandbox-required" {
            crate::pretool::workspace_contained::REASON.into()
        } else {
            "synthetic_projection".into()
        };
        let result = super::rejudge(
            raw.clone(),
            &payload,
            crate::pretool::PathContext::default(),
            |_| {
                called.set(true);
                projected.clone()
            },
        );
        assert!(called.get(), "fixture must reach the redirect judge");
        if action == "sandbox-required" {
            assert_eq!(result, raw);
        } else {
            assert_eq!(result, projected);
        }
    }
}
