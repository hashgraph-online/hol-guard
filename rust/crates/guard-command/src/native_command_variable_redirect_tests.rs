use super::{project_variable_target, with_redirects_projected};

#[test]
fn a_leading_variable_in_a_redirect_target_is_pointed_at_the_project() {
    for (command, expected) in [
        (
            "gh pr view 12 > \"$TMPDIR/pr.json\"",
            "gh pr view 12 > \"./pr.json\"",
        ),
        (
            "gh pr view 12 > $TMPDIR/pr.json",
            "gh pr view 12 > ./pr.json",
        ),
        (
            "gh pr view 12 > \"${OUT}/pr.json\"",
            "gh pr view 12 > \"./pr.json\"",
        ),
        (
            "gh pr view 12 > $OUT",
            "gh pr view 12 > ./guard-variable-redirect.out",
        ),
        (
            "gh pr view 12 > \"${OUT_DIR}.json\"",
            "gh pr view 12 > \"./guard-variable-redirect.out.json\"",
        ),
        (
            "gh pr view 12 > $OUT.json",
            "gh pr view 12 > ./guard-variable-redirect.out.json",
        ),
    ] {
        assert_eq!(
            with_redirects_projected(command, project_variable_target).as_deref(),
            Some(expected),
            "{command}"
        );
    }
    for command in [
        "gh pr view 12 > \"$HOME/pr.json\"",
        "echo x > '$TMPDIR/notes.txt'",
        "echo x > notes.txt",
        "echo '> $TMPDIR/notes.txt'",
    ] {
        assert_eq!(
            with_redirects_projected(command, project_variable_target),
            None,
            "{command}"
        );
    }
}
