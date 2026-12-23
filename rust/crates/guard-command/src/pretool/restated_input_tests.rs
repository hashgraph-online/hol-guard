use std::cell::Cell;

use serde_json::json;

use super::*;

#[test]
fn an_unlaunchable_containment_result_keeps_the_original_refusal() {
    // Only exercise the passive restatement/decision path. No program runs.
    let payload = json!({
        "tool_name": "Bash",
        "tool_input": {"command": r#"grep -q sample <<< "$saved""#}
    });
    let mut original = super::super::omp_bash_cwd_missing("claude-code", "PreToolUse");
    original.reason_code = "native_command_extension_evaluation_failed".into();
    assert_eq!(original.minimum_action, "block");
    assert_eq!(original.decision, "deny");
    let context = crate::pretool::PathContext::default();

    for action in ["sandbox-required", "allow", "review"] {
        let called = Cell::new(false);
        let result = rejudge(original.clone(), &payload, context, |_| {
            called.set(true);
            let mut projected = original.clone();
            projected.minimum_action = action.into();
            projected.policy_action = action.into();
            projected.decision = if action == "allow" { "allow" } else { "deny" }.into();
            projected.reason_code = crate::pretool::workspace_contained::REASON.into();
            projected
        });
        assert!(called.get(), "fixture must reach the restated judge");
        if action == "sandbox-required" {
            assert_eq!(result.minimum_action, original.minimum_action);
            assert_eq!(result.policy_action, original.policy_action);
            assert_eq!(result.reason_code, original.reason_code);
            assert_eq!(result.decision, original.decision);
        } else {
            assert_eq!(result.minimum_action, action);
            assert_eq!(result.policy_action, action);
            assert_eq!(
                result.decision,
                if action == "allow" { "allow" } else { "deny" }
            );
        }
    }
}

#[test]
fn a_box_only_contained_entry_asked_for_falls_back_to_the_review() {
    // Only exercise the passive restatement/decision path. No program runs.
    let payload = json!({
        "tool_name": "Bash",
        "tool_input": {"command": r#"grep -q sample <<< "$saved""#}
    });
    let mut original = super::super::omp_bash_cwd_missing("claude-code", "PreToolUse");
    original.reason_code = "native_command_extension_evaluation_failed".into();
    let context = crate::pretool::PathContext::default();

    let result = rejudge(original.clone(), &payload, context, |judged| {
        let without_entry =
            judged.get(crate::contained_entry::UNREACHABLE_FIELD) == Some(&json!(true));
        let mut projected = original.clone();
        let (action, reason) = if without_entry {
            ("review", "native_command_review_required")
        } else {
            (
                "sandbox-required",
                crate::pretool::workspace_contained::REASON,
            )
        };
        projected.minimum_action = action.into();
        projected.policy_action = action.into();
        projected.reason_code = reason.into();
        projected
    });
    assert_eq!(result.minimum_action, "review");
    assert_eq!(result.policy_action, "review");
    assert_eq!(result.decision, "deny");
    assert_eq!(result.reason_code, "native_command_review_required");
}

#[test]
fn a_kept_value_fed_to_a_filter_reads_as_a_pipe() {
    for (text, piped) in [
        (
            r#"o=$(cat a); grep -q ok <<<"$o" && echo yes"#,
            r#"o=$(cat a); printf '%s\n' "$o" | grep -q ok && echo yes"#,
        ),
        (r#"sort <<< "${o}""#, r#"printf '%s\n' "${o}" | sort"#),
        ("grep -c ok <<< $o", r#"printf '%s\n' "$o" | grep -c ok"#),
        (
            r#"if ! grep -q ok <<< "$o" 2>/dev/null; then echo no; fi"#,
            r#"if ! printf '%s\n' "$o" | grep -q ok 2>/dev/null; then echo no; fi"#,
        ),
        (
            r#"n=$(wc -l <<<"$o"); head -1 <<<"$p""#,
            r#"n=$(printf '%s\n' "$o" | wc -l); printf '%s\n' "$p" | head -1"#,
        ),
        (
            r#"grep -c src <<<"$(git log "$b" | tail -3)""#,
            r#"printf '%s\n' "$(git log "$b" | tail -3)" | grep -c src"#,
        ),
    ] {
        assert_eq!(here_strings_piped(text).as_deref(), Some(piped), "{text}");
    }
}

#[test]
fn other_here_strings_stay_as_written() {
    for text in [
        // Programs that run what they read, or keep it in this shell.
        r#"bash <<<"$o""#,
        r#"sh -s <<<"$o""#,
        r#"python3 <<<"$o""#,
        r#"python3 - <<<"$o""#,
        r#"xargs rm <<<"$o""#,
        r#"ssh web-1 <<<"$o""#,
        r#"tee f <<<"$o""#,
        r#"read -r a <<<"$o""#,
        r#"while read -r a; do echo x; done <<<"$o""#,
        r#"tools/grep x <<<"$o""#,
        r#"X=1 grep x <<<"$o""#,
        // The last of several inputs wins, which a pipe would not show.
        r#"grep x <<<"$o" <<<"$p""#,
        r#"grep x <<<"$o" < f"#,
        r#"grep x 3<<<"$o""#,
        // Words quoted in more than one piece, or that set a name.
        r#"grep x <<<"$o"' '"$p""#,
        r#"grep x <<<"${o:=a}""#,
        // Expansions that run, evaluate or change something.
        r#"sort <<<"${o@P}""#,
        r#"cat <<<~/$o"#,
        r#"cat <<<"$@""#,
        "cat <<<$@",
        r#"sort <<<${o@P}"#,
        r#"sort <<<"${o:1:n}""#,
        r#"sort <<<"${o[n]}""#,
        r#"sort <<<"${!o}""#,
        r#"sort <<<"$(echo "${o@P}")""#,
        "grep x <<<plain",
        r#"echo 'grep x <<<"$o"'"#,
        r#"<<<"$o" grep x"#,
        // `printf` would take over an output redirect ahead of the program.
        r#">out grep x <<<"$o""#,
        r#"echo a; 2>&1 >out grep x <<<"$o""#,
        r#"2>/dev/null grep x <<<"$o""#,
    ] {
        assert_eq!(here_strings_piped(text), None, "{text}");
    }
}
