//! A step between `cd` into a new worktree and a later Git read must leave the
//! shell as it was. One that sets `PATH` would have that read run a file the
//! checkout supplies.
#![cfg(unix)]

use crate::worktree_chain_fixture::{assert_allowed, assert_reviewed, repository};

fn chain(step: &str) -> String {
    format!(
        "git worktree add ../app-flat origin/main && cd ../app-flat && {step} && git status --short"
    )
}

#[test]
fn a_step_that_sets_a_variable_keeps_its_review() {
    let (_cleanup, home, repository) = repository("assigns");
    for step in [
        "printf -v PATH .",
        "2>/dev/null printf -v PATH .",
        ">/dev/null printf -v PATH .",
        "2>&1 printf -v PATH .",
        "time printf -v PATH .",
        "time 2>/dev/null printf -v PATH .",
        "2>/dev/null printf '%s%n' ab PATH",
        "printf '%d' PATH=1",
        "echo $((PATH=1))",
        "echo \"$((PATH=1))\"",
        "echo $[PATH=1]",
        "head -n $((PATH=5)) tracked.txt",
        "test -v 'path[PATH=1]'",
    ] {
        assert_reviewed(&home, &repository, &chain(step));
    }
}

#[test]
fn a_step_that_only_prints_is_still_allowed() {
    let (_cleanup, home, repository) = repository("prints");
    for step in [
        "printf 'ready\\n'",
        "printf '%s=%s\\n' branch flat",
        "printf '%d files\\n' 3",
        "echo $((1 + 2))",
        "test -f tracked.txt",
        "2>/dev/null cat tracked.txt",
        "time cat tracked.txt",
    ] {
        assert_allowed(&home, &repository, &chain(step));
    }
}
