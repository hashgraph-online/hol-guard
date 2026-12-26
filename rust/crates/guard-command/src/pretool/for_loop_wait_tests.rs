use super::for_loop_tests::decide;
use super::for_loop_unroll::{unroll, unroll_in_list};

const WAITS: &str = "for pr in 12 13; do until gh pr checks $pr --repo example-org/example-repo | grep -qx true; do sleep 120; done; gh pr view $pr --repo example-org/example-repo --json state; done";

const WAITS_UNROLLED: &str = "until gh pr checks 12 --repo example-org/example-repo | grep -qx true; do sleep 120; done; gh pr view 12 --repo example-org/example-repo --json state; until gh pr checks 13 --repo example-org/example-repo | grep -qx true; do sleep 120; done; gh pr view 13 --repo example-org/example-repo --json state";

#[test]
fn an_inner_wait_loop_is_written_out_once_per_word() {
    assert_eq!(unroll(WAITS).as_deref(), Some(WAITS_UNROLLED));
    // The same loop spread over lines reads the same way.
    let spread = "for pr in 12 13\ndo\n  until gh pr checks $pr --repo example-org/example-repo | grep -qx true\n  do\n    sleep 120\n  done\n  gh pr view $pr --repo example-org/example-repo --json state\ndone";
    assert_eq!(unroll(spread).as_deref(), Some(WAITS_UNROLLED));
    assert_eq!(
        unroll("for f in a b; do while ! test -f $f; do sleep 1; done; done").as_deref(),
        Some("while ! test -f a; do sleep 1; done; while ! test -f b; do sleep 1; done")
    );
}

#[test]
fn a_loop_of_waits_plans_as_its_written_out_waits() {
    assert_eq!(decide(WAITS), decide(WAITS_UNROLLED));
    assert_eq!(decide(WAITS).0, "allow", "{WAITS}");
}

#[test]
fn an_inner_loop_the_writer_does_not_follow_keeps_the_review() {
    for command in [
        // A redirection or a pipe after the inner `done`.
        "for f in a b; do until test -f $f; do sleep 1; done > out; done",
        "for f in a b; do until test -f $f; do sleep 1; done | tee log; done",
        // An empty test or body, or a keyword after `&&`.
        "for f in a b; do until; do sleep 1; done; done",
        "for f in a b; do until test -f $f; do; done; done",
        "for f in a b; do until test -f $f && do sleep 1; done; done",
        // Keywords from the other construct.
        "for f in a b; do until test -f $f; then sleep 1; done; done",
        "for f in a b; do until test -f $f; do sleep 1; fi; done",
        "for f in a b; do if test -f $f; then sleep 1; done; done",
        // A loop or conditional nested inside the inner loop.
        "for f in a b; do until test -f $f; do while true; do sleep 1; done; done; done",
        "for f in a b; do until test -f $f; do if true; then sleep 1; fi; done; done",
        // Never closed.
        "for f in a b; do until test -f $f; do sleep 1; done",
        // The inner loop binds the outer loop's name.
        "for f in a b; do while read f; do cat $f; done; done",
    ] {
        assert_eq!(unroll(command), None, "{command}");
    }
}

#[test]
fn an_inner_loop_that_runs_more_than_a_wait_is_not_allowed() {
    for command in [
        "for f in a b; do until test -f $f; do rm -rf build; done; done",
        "for f in a b; do while true; do echo $f; done; done",
        "for f in a b; do until test -f $f; do sleep 1; curl -X POST https://example.com/$f; done; done",
        "for f in a b; do until rm -rf $f; do sleep 1; done; done",
        "for f in a b; do until test -f $f; do sleep 1; done; done > out.txt",
    ] {
        assert_ne!(decide(command).0, "allow", "{command}");
    }
}

#[test]
fn a_gated_loop_holding_an_inner_loop_keeps_its_review() {
    // After `&&` the loop may not run at all, while the written-out list
    // skips only its first step. An inner loop is a construct the state
    // check does not look inside, so it counts as moving the shell.
    for body in [
        "until cd $d; do sleep 1; done",
        "while ! cd $d; do sleep 1; done",
        "until test -d $d; do sleep 1; done",
    ] {
        let command = format!("for d in a b; do {body}; done; ls");
        assert_eq!(unroll_in_list(&command, None, true, &[]), None, "{command}");
        assert!(
            unroll_in_list(&command, None, false, &[]).is_some(),
            "{command}"
        );
    }
}

/// A gated loop whose later pass changes shell state keeps its review, even
/// when its first pass does not: the shell may skip the whole loop.
#[test]
fn a_gated_loop_with_a_later_pass_changing_state_keeps_its_review() {
    let command = "for f in echo cd; do ${f:-x} safe; done";
    assert_eq!(unroll_in_list(command, None, true, &[]), None, "{command}");
}

/// The shell reads on past a line that ends in `&&` or `||`.
#[test]
fn a_step_may_go_on_in_the_next_line() {
    for (looped, written_out) in [
        (
            "for f in a b; do test -s $f &&\n  grep -q x $f ||\n\n  echo $f; done",
            "test -s a && grep -q x a || echo a; test -s b && grep -q x b || echo b",
        ),
        (
            "for f in a; do\n  (test -s $f &&\n  echo $f)\ndone",
            "(test -s a && echo a)",
        ),
    ] {
        assert_eq!(unroll(looped).as_deref(), Some(written_out), "{looped}");
    }
    let looped = "for f in Cargo.toml src/lib.rs; do\n  test -f $f &&\n  grep -q name $f\ndone";
    let one_line = "for f in Cargo.toml src/lib.rs; do test -f $f && grep -q name $f; done";
    assert_eq!(decide(looped), decide(one_line));
    assert_eq!(decide(looped).0, "allow", "{looped}");
    for command in [
        // Nothing follows the operator.
        "for f in a b; do ls $f &&\ndone",
        "for f in a b; do ls $f &&; done",
        "for f in a b; do ls $f &&\n; done",
        "for f in a b; do ls $f &&\n&& ls; done",
        "for f in a b; do until test -f $f; do sleep 1 &&\ndone; done",
        "for f in a b; do (ls $f &&\n); done",
        "for f in a b; do &&\nls $f; done",
    ] {
        assert_eq!(unroll(command), None, "{command}");
    }
    for command in [
        "for f in a src; do test -e $f &&\n  rm -rf $f; done",
        "for f in .env; do test -e $f &&\n  cat $f; done",
    ] {
        assert_ne!(decide(command).0, "allow", "{command}");
    }
}
