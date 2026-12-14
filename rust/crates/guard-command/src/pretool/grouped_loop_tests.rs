//! A loop written inside a subshell or brace group runs the same commands as
//! the bare loop, so the group gets the bare loop's decision.

use super::for_loop_tests::decide;

#[test]
fn a_grouped_wait_loop_matches_the_bare_loop() {
    for (grouped, bare) in [
        (
            "(until test -f Cargo.toml; do sleep 5; done)",
            "until test -f Cargo.toml; do sleep 5; done",
        ),
        (
            "(while ! test -f Cargo.toml; do sleep 5; done)",
            "while ! test -f Cargo.toml; do sleep 5; done",
        ),
        (
            "{ until test -f Cargo.toml; do sleep 5; done; }",
            "until test -f Cargo.toml; do sleep 5; done",
        ),
        (
            "(for n in 1 2; do sleep 1; done)",
            "for n in 1 2; do sleep 1; done",
        ),
        (
            "(until test -d .; do sleep 1; done; echo ready)",
            "until test -d .; do sleep 1; done; echo ready",
        ),
        (
            "(while ! test -d .; do sleep 1; done; echo ready)",
            "while ! test -d .; do sleep 1; done; echo ready",
        ),
    ] {
        assert_eq!(decide(bare).0, "allow", "{bare}");
        assert_eq!(decide(grouped), decide(bare), "{grouped}");
    }
}

/// The group is its list, so a delete or a secret read inside a grouped
/// loop keeps the review the bare loop gets.
#[test]
fn a_grouped_loop_keeps_the_body_review() {
    for command in [
        "(until test -f Cargo.toml; do rm -rf src; done)",
        "(for n in 1 2; do rm README.md; done)",
        "{ while ! test -f Cargo.toml; do cat ~/.ssh/id_rsa; done; }",
        "(until test -f Cargo.toml; do sleep 5; done) && rm -rf src",
        "(until test -d .; do sleep 1; done; rm README.md)",
    ] {
        assert_ne!(decide(command).0, "allow", "{command}");
    }
}
