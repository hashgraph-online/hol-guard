use super::rewrite;

#[test]
fn a_rewritten_input_keeps_required_containment_or_the_original_refusal() {
    use super::super::chain_literals::launch::synthetic_verdict;
    use super::{rejudge, settle_projected};

    let raw = synthetic_verdict("block", "native_command_extension_evaluation_failed");
    let sandbox = synthetic_verdict("sandbox-required", "native_workspace_containment_required");
    assert_eq!(
        settle_projected(raw.clone(), sandbox.clone(), |_| false),
        raw
    );
    assert_eq!(
        settle_projected(raw.clone(), sandbox.clone(), |_| true),
        sandbox
    );

    for floor in ["block", "review", "require-reapproval", "allow", "warn"] {
        let projected = synthetic_verdict(floor, "native_synthetic_projection");
        let result = settle_projected(raw.clone(), projected.clone(), |_| {
            panic!("ordinary decisions must not need containment launch proof");
        });
        assert_eq!(result, projected);
    }

    let hard = synthetic_verdict("block", "native_independent_hard_refusal");
    let result = rejudge(
        hard.clone(),
        &serde_json::Value::Null,
        Default::default(),
        |_| panic!("a prior hard refusal must not run the projection"),
    );
    assert_eq!(result, hard);
}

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
        r#"x=$(read x < out.log; $x)"#,
        r#"x=$(exec < out.log; sh)"#,
        r#"x=$(bash < out.log | sort)"#,
        r#"x=$(python3 < out.log && date)"#,
        r#"x=$(wc -l < out.log | sort # note)"#,
        r#"x=$(cat a.log | sort < out.log)"#,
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
        r#"echo "$(wc -l < "$LOG")""#,
        r#"echo "$(wc -l < ${LOG:-a})""#,
        // The shell opens a connection for these.
        r#"echo "$(wc -l < /dev/tcp/example.com/80)""#,
        r#"echo "$(wc -l < "/dev/udp/example.com/53")""#,
        r#"echo "$(wc -l < $1)""#,
        r#"echo "$(wc -l < '$LOG')""#,
        r#"echo "$(wc -l < $LOG*)""#,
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
fn a_filter_keeps_what_follows_it() {
    for (raw, spelled) in [
        (
            r#"n=$(sort < out.log | uniq -c)"#,
            r#"n=$(cat out.log | sort | uniq -c)"#,
        ),
        (
            r#"n=$(wc -l < out.log | tr -d ' ')"#,
            r#"n=$(cat out.log | wc -l | tr -d ' ')"#,
        ),
        (
            r#"n=$(wc -l < out.log || echo 0)"#,
            r#"n=$(cat out.log | wc -l || echo 0)"#,
        ),
        (
            r#"n=$(wc -l < out.log 2>/dev/null || echo 0)"#,
            r#"n=$(cat out.log 2>/dev/null | wc -l 2>/dev/null || echo 0)"#,
        ),
        (
            r#"n=$(wc -l 2>/dev/null < out.log)"#,
            r#"n=$(cat out.log 2>/dev/null | wc -l 2>/dev/null)"#,
        ),
    ] {
        assert_eq!(rewrite(raw).as_deref(), Some(spelled), "{raw}");
    }
}

#[test]
fn a_name_in_the_command_words_is_kept() {
    assert_eq!(
        rewrite(r#"n=$(grep -c "$word" < out.log)"#).as_deref(),
        Some(r#"n=$(cat out.log | grep -c "$word")"#)
    );
    assert_eq!(
        rewrite(r#"n=$(grep -c "${word}" < out.log)"#).as_deref(),
        Some(r#"n=$(cat out.log | grep -c "${word}")"#)
    );
    for command in [
        r#"n=$(grep -c {a,b} < out.log)"#,
        r#"n=$(grep -c ${word}{a,b} < out.log)"#,
        r#"n=$(grep -c "${word:-a}" < out.log)"#,
    ] {
        assert_eq!(rewrite(command), None, "{command}");
    }
}

/// The shell closes the first body at `EO\` and `F`, and runs what follows.
#[test]
fn a_heredoc_whose_end_the_shell_reads_elsewhere_is_not_rewritten() {
    let lookup = "n=$(wc -l < out.log)";
    for text in [
        format!("{lookup}\ncat <<EOF\nhi\nEO\\\nF\n./rig apply\nEOF\n"),
        format!("cat <<EOF\nhi\\\nEOF\n{lookup}\nEOF\n./rig apply\n"),
    ] {
        assert_eq!(rewrite(&text), None, "{text}");
    }
    let quoted = format!("{lookup}\ncat <<'EOF'\nhi\\\nthere\nEOF\n");
    assert!(rewrite(&quoted).is_some());
}

#[test]
fn a_project_folder_named_dev_is_no_device() {
    for path in [
        "./dev/report.log",
        "dev/report.log",
        "/srv/app/dev/report.log",
    ] {
        assert_eq!(
            rewrite(&format!("n=$(wc -l < {path})")),
            Some(format!("n=$(cat {path} | wc -l)"))
        );
    }
    for path in [
        "/dev/tcp/example.com/80",
        "//dev/./udp/example.com/53",
        "../../dev/tcp/example.com/80",
        "/srv/../dev/tcp/example.com/80",
        "/dev/tcp/example.com/null",
        "/dev/udp/null",
    ] {
        assert_eq!(rewrite(&format!("n=$(wc -l < {path})")), None, "{path}");
    }
}

#[test]
fn a_heredoc_body_is_copied_as_it_stands() {
    let body = "cat > one.py <<'PY'\nprint(\"it's $(wc -l < x)\")\nPY\n";
    assert_eq!(
        rewrite(&format!("{body}n=$(wc -l < out.log)")),
        Some(format!("{body}n=$(cat out.log | wc -l)"))
    );
    assert_eq!(rewrite(&format!("{body}n=$(wc -l out.log)")), None);
    assert_eq!(rewrite("n=$(wc -l < out.log); cat <<<\"$n\""), None);
}

#[test]
fn an_unlaunchable_projected_sandbox_keeps_the_raw_refusal() {
    use super::super::chain_literals::launch::synthetic_verdict;
    use serde_json::json;
    use std::cell::Cell;

    // The current real rejudge seam must evaluate a changed payload before
    // refusing the unlaunchable containment; no shell command is executed.
    let payload = json!({
        "tool_name": "Bash",
        "tool_input": {"command": r#"echo "$(wc -l < out.log)""#}
    });
    let raw = synthetic_verdict("block", "native_command_extension_evaluation_failed");
    let projected = synthetic_verdict(
        "sandbox-required",
        crate::pretool::workspace_contained::REASON,
    );
    let calls = Cell::new(0);
    let result = super::rejudge(
        raw.clone(),
        &payload,
        crate::pretool::PathContext::default(),
        |rewritten| {
            assert_ne!(rewritten, &payload);
            calls.set(calls.get() + 1);
            projected.clone()
        },
    );
    assert_eq!(calls.get(), 1, "the projection must actually be evaluated");
    assert_eq!(
        result, raw,
        "unlaunchable containment must not become review"
    );
}

#[test]
fn a_redirected_projection_does_not_relax_existing_typed_containment() {
    use super::super::chain_literals::launch::synthetic_verdict;
    use serde_json::json;
    use std::cell::Cell;

    let payload = json!({
        "tool_name": "Bash",
        "tool_input": {"command": r#"echo "$(wc -l < out.log)""#}
    });
    let raw = synthetic_verdict(
        "sandbox-required",
        "native_command_extension_evaluation_failed",
    );
    for (floor, reason) in [
        ("allow", "native_synthetic_projection"),
        ("warn", "native_synthetic_projection"),
        ("review", "native_synthetic_projection"),
        ("require-reapproval", "native_synthetic_projection"),
        ("sandbox-required", "native_workspace_containment_required"),
        ("block", "native_command_extension_evaluation_failed"),
        ("block", "native_command_extension_uncertain"),
        ("block", "native_command_permission_disabled"),
    ] {
        let projected = synthetic_verdict(floor, reason);
        let calls = Cell::new(0);
        let result = super::rejudge(
            raw.clone(),
            &payload,
            crate::pretool::PathContext::default(),
            |rewritten| {
                assert_ne!(rewritten, &payload);
                calls.set(calls.get() + 1);
                projected.clone()
            },
        );
        assert_eq!(calls.get(), 1, "{floor}: {reason}");
        let expected = if reason == "native_command_permission_disabled" {
            &projected
        } else {
            &raw
        };
        assert_eq!(&result, expected, "{floor}: {reason}");
    }
    // A normal raw sandbox or ordinary review cannot enter the failed-block
    // rescue at all, even if an inconsistent reason string says it failed.
    for raw in [
        synthetic_verdict("sandbox-required", "native_workspace_containment_required"),
        synthetic_verdict("review", "native_command_extension_evaluation_failed"),
        synthetic_verdict(
            "require-reapproval",
            "native_command_extension_evaluation_failed",
        ),
    ] {
        let result = super::rejudge(
            raw.clone(),
            &payload,
            crate::pretool::PathContext::default(),
            |_| panic!("only the typed failed block may be ordinarily rescued"),
        );
        assert_eq!(result, raw);
    }
}
