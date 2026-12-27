use super::*;

/// A polling loop that saves the exit status, and a copy loop behind a plain
/// uppercase path setting, run the programs their text names. They reached an
/// evaluation failure and blocked outright, with no approval left to give
/// them, while the same words without the loop reached review.
#[test]
fn a_loop_after_a_saved_status_or_a_plain_setting_reaches_review() {
    let (home, project) = verified_context();
    let binding = binding_with_layers(serde_json::json!([]));
    for command in [
        "until gh pr checks 12 -R example-org/app --required >/tmp/w/checks.txt 2>&1; rc=$?; [ $rc -ne 8 ]; do sleep 60; done; echo rc=$rc; grep -v -E '\\bpass\\b' /tmp/w/checks.txt | head -n 20",
        "until gh pr checks 12; rc=$?; [ $rc -ne 8 ]; do sleep 60; done",
        "while true; do npm test; status=$?; [ $status -eq 0 ] && break; sleep 5; done",
        "H=/tmp/h; for f in n1 n2; do cp $f.md $H/a/; done",
        "H=/tmp/h; M=/tmp/m; mkdir -p $H/a $H/b && cp f $H/x && for f in n1 n2; do cp $M/$f.md $H/a/; done && cd /tmp && zip -qr out.zip h && unzip -l out.zip | tail",
        "until git config --file loop-runs.txt --add gauntlet.loop ok; rc=$?; [ $rc -eq 0 ]; do sleep 1; done; echo rc=$rc",
        "H=/tmp/other-project/copies; mkdir -p $H && for f in notes; do cp /tmp/other-project/$f.md $H/; done",
    ] {
        let result = evaluate_in(&binding, command, home.path(), &project);
        assert_eq!(
            (result.minimum_action.as_str(), result.reason_code.as_str()),
            ("review", "native_command_review_required"),
            "{command}"
        );
    }
}

/// A setting before a heredoc is projected now, so the write it redirects is
/// reviewed on its own merits instead of failing the evaluation.
#[test]
fn a_setting_before_a_heredoc_reviews_the_write_it_redirects() {
    let (home, project) = verified_context();
    let binding = binding_with_layers(serde_json::json!([]));
    let result = evaluate_in(
        &binding,
        "OUT=/tmp/o sort <<'EOF' > out.txt\nb\nEOF",
        home.path(),
        &project,
    );
    // Windows has no such `/tmp`, so the review there names no write.
    let reason = if cfg!(windows) {
        "native_command_review_required"
    } else {
        "native_command_redirect_write_review"
    };
    assert_eq!(
        (result.minimum_action.as_str(), result.reason_code.as_str()),
        ("review", reason)
    );
}

/// A setting a program reads, a value the text does not spell, and a command
/// word built from the setting keep the evaluation failure.
#[test]
fn a_loop_after_a_setting_the_text_does_not_bound_still_blocks() {
    let (home, project) = verified_context();
    let binding = binding_with_layers(serde_json::json!([]));
    for command in [
        "X=$Y; for f in a b; do $X $f; done",
        "H=$Y; for f in a b; do cp $f $H/; done",
        "H=\"$Y/a\"; for f in a b; do cp $f $H/; done",
        "GIT_DIR=/x; for f in a b; do git log $f; done",
        "NODE_OPTIONS=--require=x; for f in a b; do node $f; done",
        "PATH=/tmp/bin; for f in a b; do cp $f /tmp/h/; done",
        "rc=$SECRET; until gh pr checks 12; do sleep 60; done; echo $rc",
        "PATH=$?; for f in a b; do cp $f /tmp/h/; done",
        "GIT_DIR=$?; for f in a b; do git log $f; done",
        "STATUS=$?; for f in a b; do cp $f /tmp/h/; done",
        "GH_TOKEN=$?; until gh pr checks 12; do sleep 60; done",
    ] {
        let result = evaluate_in(&binding, command, home.path(), &project);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
        assert_ne!(
            result.minimum_action, "review",
            "{command}: {}",
            result.reason_code
        );
    }
}

/// Saving a patch and then restoring the file is how agents back out an edit.
/// The restore may leave a committed symlink, but the write ran first, so the
/// chain reaches the review the restore reaches on its own instead of
/// blocking outright.
#[test]
fn a_write_before_a_working_tree_restore_reaches_review() {
    let (home, project) = verified_context();
    let binding = binding_with_layers(serde_json::json!([]));
    for command in [
        "echo hi > p.txt && git checkout src/a.py",
        "echo hi > p.txt; git restore src/a.py",
        "git diff src/a.py > /tmp/p.patch && git checkout src/a.py && python -m pytest -x",
    ] {
        let result = evaluate_in(&binding, command, home.path(), &project);
        assert_eq!(
            (result.minimum_action.as_str(), result.reason_code.as_str()),
            ("review", "native_command_review_required"),
            "{command}"
        );
    }
    let result = evaluate_in(
        &binding,
        "git checkout src/a.py && echo hi > p.txt",
        home.path(),
        &project,
    );
    assert_eq!(
        result.reason_code,
        "native_command_extension_evaluation_failed"
    );
}
