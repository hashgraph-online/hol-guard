use super::*;

/// Polls that wait on a CI run, a pull request or the clock and leave
/// through a `case` on the value they read. Each pass reads one value and
/// prints or sleeps, so the loop does nothing one pass does not.
#[test]
fn case_polls_are_allowed() {
    let binding = binding_with_layers(serde_json::json!([]));
    for command in [
        r#"for attempt in $(seq 1 3); do s=$(gh run view 4751 --repo example-org/widgets --json status --jq .status); case "$s" in queued|in_progress) sleep 1;; *) echo "CI: $s"; break;; esac; done"#,
        r#"for attempt in {1..3}; do state=$(gh pr view 12 --repo example-org/widgets --json state --jq .state); case "$state" in OPEN) sleep 1;; *) break;; esac; done; echo "$state""#,
        r#"for i in $(seq 1 60); do s=$(gh run view 4751 --repo example-org/widgets --json status,conclusion -q '.status'); case "$s" in completed*) echo "$s"; break;; esac; sleep 60; done"#,
        r#"while true; do s=$(gh run view 4751 --repo example-org/widgets --json status,conclusion --jq '.status + " " + .conclusion'); case "$s" in completed*) echo "CI $s"; break;; esac; sleep 60; done"#,
        r#"while :; do state=$(gh pr view 12 --repo example-org/widgets --json state --jq .state); case "$state" in MERGED|CLOSED) break;; *) echo "still $state"; sleep 30;; esac; done"#,
        r#"until false; do s="$(gh run view 7 --repo example-org/widgets --json status --jq ".status")"; case $s in completed) echo finished; break;; esac; sleep 15; done"#,
        r#"while true; do t=$(date +%H); case $t in 18) break;; esac; sleep 300; done; echo evening"#,
        r#"while true; do s=$(gh run view 4751 --repo example-org/widgets --json status --jq .status); case "$s" in completed*) break;; esac; sleep 60; done"#,
        r#"while true; do s=$(gh run view 4751 --repo example-org/widgets --json status,conclusion); case "$s" in *completed*) break;; esac; sleep 60; done"#,
        r#"while true; do s=$(gh run view 4751 --repo example-org/widgets --json status --jq .status); if [ "$s" = completed ]; then break; fi; sleep 60; done"#,
        r#"while true; do s=$(gh pr checks 12 --repo example-org/widgets --json state --jq '.[].state'); echo "$s"; case "$s" in *PENDING*) sleep 30;; *) break;; esac; done"#,
        r#"while true; do s=$(gh run view 4751 --repo example-org/widgets --json status --jq .status); case "$s" in queued|in_progress) sleep 5;; *) echo "CI: $s"; break;; esac; done"#,
        r#"while :; do state=$(gh pr view 12 --repo example-org/widgets --json state --jq .state); case "$state" in OPEN) sleep 5;; *) echo "PR: $state"; break;; esac; done"#,
        r#"while true; do s=$(gh run view 4751 --repo example-org/widgets --json status --jq .status); if [ "$s" != in_progress ]; then echo "CI: $s"; break; fi; sleep 5; done"#,
        r#"state=$(gh pr view 12 --repo example-org/widgets --json state --jq .state); echo "PR: $state""#,
        r#"while true; do t=$(date +%Y); case $t in 20*) echo "year $t"; break;; esac; sleep 5; done"#,
    ] {
        let result = evaluate(&binding, command);
        assert_eq!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}

/// The arm that leaves still faces the ordinary proofs, and a value read
/// from a credential keeps its review.
#[test]
fn case_polls_that_do_more_keep_their_review() {
    let binding = binding_with_layers(serde_json::json!([]));
    for command in [
        r#"for i in $(seq 3); do s=$(gh run rerun 4751); case $s in ok) break;; esac; sleep 1; done"#,
        r#"for i in {1..3}; do s=$(gh pr view 12 --json state); case $s in *) rm -rf notes; break;; esac; sleep 1; done"#,
        r#"while true; do s=$(date +%s); case $s in 1*) rm -rf ~/notes; break;; esac; sleep 1; done"#,
        r#"while true; do s=$(cat ~/.ssh/id_rsa); case $s in x*) break;; esac; sleep 1; done"#,
        r#"while true; do s=$(date +%s); case $s in 1*) break;; *) rm -rf ~/notes;; esac; sleep 1; done"#,
        r#"while true; do s=$(gh run view 4751 --repo example-org/widgets --json status --jq .status); case "$s" in completed*) gh pr merge 12 --repo example-org/widgets --squash; break;; esac; sleep 60; done"#,
        r#"while true; do s=$(gh run rerun 4751 --repo example-org/widgets); case "$s" in *) break;; esac; done"#,
        r#"while true; do s=$(gh run view 4751 --repo example-org/widgets --json status --jq .status); if [ "$s" = completed ]; then rm -rf ~/notes; break; fi; sleep 60; done"#,
    ] {
        let result = evaluate(&binding, command);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}
