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

/// This exercises only the projection decision seam. The mock's required
/// containment is intentionally not launchable in an empty raw context.
#[test]
fn an_unlaunchable_projected_sandbox_keeps_the_raw_refusal() {
    use std::cell::Cell;

    use guard_contracts::{
        PreToolActionTypeV1, PreToolActionV1, PreToolOperationV1, PreToolResultV1,
        PRE_TOOL_ACTION_V1_SCHEMA, PRE_TOOL_RESULT_V1_SCHEMA,
    };
    use serde_json::json;

    let payload = json!({
        "tool_name": "Bash",
        "tool_input": {"command": r#"echo "$(wc -l < out.log)""#}
    });
    let raw = PreToolResultV1 {
        schema: PRE_TOOL_RESULT_V1_SCHEMA.to_owned(),
        version: 1,
        authority: "rust".to_owned(),
        action: PreToolActionV1 {
            schema: PRE_TOOL_ACTION_V1_SCHEMA.to_owned(),
            version: 1,
            harness: "zcode".to_owned(),
            event: "PreToolUse".to_owned(),
            action_type: PreToolActionTypeV1::Command,
            operation: PreToolOperationV1::Unknown,
            bounded: false,
            sensitive_target: false,
        },
        decision: "deny".to_owned(),
        policy_action: "block".to_owned(),
        minimum_action: "block".to_owned(),
        reason_code: "native_command_extension_evaluation_failed".to_owned(),
        reason: "synthetic raw refusal".to_owned(),
        explicitly_benign: false,
        command_extensions: None,
        prompt_risk_classes: Vec::new(),
    };
    let projected = PreToolResultV1 {
        minimum_action: "sandbox-required".to_owned(),
        policy_action: "sandbox-required".to_owned(),
        reason_code: crate::pretool::workspace_contained::REASON.to_owned(),
        reason: "synthetic projected containment".to_owned(),
        ..raw.clone()
    };
    let calls = Cell::new(0);
    let result = super::rejudge(
        raw.clone(),
        &payload,
        crate::pretool::PathContext::default(),
        |rewritten| {
            assert_ne!(rewritten, &payload);
            assert_eq!(
                rewritten.get(crate::contained_entry::UNREACHABLE_FIELD) == Some(&json!(true)),
                calls.get() == 1,
            );
            calls.set(calls.get() + 1);
            projected.clone()
        },
    );
    assert_eq!(
        calls.get(),
        2,
        "judge must check the mandatory floor without optional entry"
    );
    assert_eq!(
        result, raw,
        "unlaunchable containment must not become review"
    );
}

#[test]
fn a_box_only_optional_entry_keeps_the_plain_review_for_two_substitutions() {
    use serde_json::json;
    use std::cell::Cell;

    let payload = json!({
        "tool_name": "Bash",
        "tool_input": {"command": r#"s="$(wc -l < README.md) $(wc -c < README.md)"; echo "$s""#}
    });
    let mut raw = super::super::omp_bash_cwd_missing("claude-code", "PreToolUse");
    raw.reason_code = "native_command_extension_evaluation_failed".into();
    let mut reviewed = raw.clone();
    reviewed.minimum_action = "review".into();
    reviewed.policy_action = "review".into();
    reviewed.decision = "deny".into();
    reviewed.reason_code = "native_command_review_required".into();
    reviewed.action.sensitive_target = false;
    reviewed.explicitly_benign = false;
    let mut boxed = reviewed.clone();
    boxed.minimum_action = "sandbox-required".into();
    boxed.policy_action = "sandbox-required".into();
    boxed.reason_code = crate::pretool::workspace_contained::REASON.into();

    for (second, expected) in [
        (reviewed.clone(), reviewed.clone()),
        (boxed.clone(), raw.clone()),
        (
            {
                let mut value = reviewed.clone();
                value.minimum_action = "allow".into();
                value.policy_action = "allow".into();
                value.decision = "allow".into();
                value
            },
            raw.clone(),
        ),
        (
            {
                let mut value = reviewed.clone();
                value.reason_code = "native_command_extension_evaluation_timed_out".into();
                value
            },
            raw.clone(),
        ),
        (
            {
                let mut value = reviewed.clone();
                value.action.sensitive_target = true;
                value
            },
            raw.clone(),
        ),
    ] {
        let calls = Cell::new(0);
        let result = super::rejudge(
            raw.clone(),
            &payload,
            crate::pretool::PathContext::default(),
            |rewritten| {
                let disabled =
                    rewritten.get(crate::contained_entry::UNREACHABLE_FIELD) == Some(&json!(true));
                assert_eq!(disabled, calls.get() == 1);
                calls.set(calls.get() + 1);
                if disabled {
                    second.clone()
                } else {
                    boxed.clone()
                }
            },
        );
        assert_eq!(calls.get(), 2);
        assert_eq!(result, expected);
    }
    for first in [
        {
            let mut value = boxed.clone();
            value.action.sensitive_target = true;
            value
        },
        {
            let mut value = boxed.clone();
            value.reason = crate::contained_entry::UNFINISHED_ENTRY_REASON.into();
            value
        },
        {
            let mut value = boxed.clone();
            value.reason_code = "intrinsic-profile".into();
            value
        },
    ] {
        let calls = Cell::new(0);
        let result = super::rejudge(
            raw.clone(),
            &payload,
            crate::pretool::PathContext::default(),
            |rewritten| {
                assert_ne!(
                    rewritten.get(crate::contained_entry::UNREACHABLE_FIELD),
                    Some(&json!(true))
                );
                calls.set(calls.get() + 1);
                first.clone()
            },
        );
        assert_eq!(calls.get(), 1);
        assert_eq!(result, raw);
    }
}
