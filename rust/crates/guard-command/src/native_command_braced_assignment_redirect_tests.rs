use super::*;

/// A braced expansion assigned to a name, such as `id=${t%%:*}`, followed by
/// a `>/dev/null` redirect is an ordinary loop over IDs. The controls pass
/// failed to read it and the command was blocked with no approval to give,
/// while the same command without the redirect got a normal review.
#[test]
fn a_braced_assignment_beside_a_null_redirect_is_never_an_evaluation_failure() {
    let (home, project) = verified_context();
    let binding = binding_with_layers(serde_json::json!([]));
    // A loop that spells its words is judged as the passes it runs: both the
    // print and the read run on their own. The others need the repository.
    for (command, expected) in [
        (
            r#"for t in A; do id=${t%%:*}; echo "$id" >/dev/null; done"#,
            "allow",
        ),
        (r#"t=v1:x; id=${t}; git log "$id" >/dev/null"#, "review"),
        (
            r#"for t in av1; do id=${t#a}; git log "$id" 2>/dev/null; done"#,
            "review",
        ),
        (
            r#"for t in A; do id=${t%%:*}; gh pr view "$id" >/dev/null; done"#,
            "allow",
        ),
    ] {
        let result = evaluate_in(&binding, command, home.path(), &project);
        let detail = result
            .command_extensions
            .as_ref()
            .and_then(|observed| observed.evaluation_error.clone());
        assert_ne!(
            result.reason_code, "native_command_extension_evaluation_failed",
            "{command}: {detail:?}"
        );
        // The redirect never changes the answer the same command gets
        // without it.
        assert_eq!(
            result.minimum_action, expected,
            "{command}: {}",
            result.reason_code
        );
    }
    // Here the earlier step is a plain literal, so `id` is the literal `A`
    // and the command is `echo A >/dev/null`, which prints nothing anywhere.
    let command = r#"t=A:b; id=${t%%:*}; echo "$id" >/dev/null"#;
    let result = evaluate_in(&binding, command, home.path(), &project);
    assert_eq!(
        result.minimum_action, "allow",
        "{command}: {}",
        result.reason_code
    );
}

/// Reading the assignment as a plain copy never rewrites where a redirect
/// writes. A target built from an expansion keeps its evaluation failure, and
/// a write to a real file still asks.
#[test]
fn a_braced_assignment_never_clears_the_redirect_it_sits_beside() {
    let (home, project) = verified_context();
    let binding = binding_with_layers(serde_json::json!([]));
    for command in [
        r#"id=${t%%:*}; echo "$id" >${HOME%/*}/notes"#,
        r#"id=${t%%:*}; echo "$id" >${out}"#,
        r#"for t in A; do id=${t%%:*}; echo "$id" >>~/.bashrc; done"#,
    ] {
        let result = evaluate_in(&binding, command, home.path(), &project);
        assert_eq!(
            result.minimum_action, "block",
            "{command}: {}",
            result.reason_code
        );
    }
    for command in [
        r#"id=${t%%:*}; echo "$id" > out.txt"#,
        r#"for t in A; do id=${t#v}; printf '%s\n' "$id" >> ids.log; done"#,
    ] {
        let result = evaluate_in(&binding, command, home.path(), &project);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}
