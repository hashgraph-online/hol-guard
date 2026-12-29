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
        "print -v PATH .",
        "2>/dev/null print -rv PATH .",
        "print -n -v PATH .",
        "print -f '%d' PATH=1",
        "echo $((PATH=1))",
        "echo \"$((PATH=1))\"",
        "echo $[PATH=1]",
        "head -n $((PATH=5)) tracked.txt",
        "test -v 'path[PATH=1]'",
        "test -v >/dev/null 'path[PATH=1]'",
        "test -t PATH=1",
        "test -t LINES",
        "test PATH=1 -gt 0",
        "test 0 -lt PATH=1",
        "[ PATH=1 -gt 0 ]",
        "printf '%d' PATH++",
        "printf '%d' LINES",
        "printf '%*s' PATH=1 x",
        "printf '%.*s' PATH=1 x",
        "printf '%2$d' 3 PATH=1",
        "printf '%s %d ' a 1 b PATH=1",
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
        "printf '%s: %d\\n' mode=fast 3",
        "printf '%5.1f%%\\n' 12.5",
        "echo $((1 + 2))",
        "echo $((0x10 + 2))",
        "echo \"${#HOME}\" mode=short",
        "test -v HOME",
        "test -n -v",
        "printf '%d' 0x10",
        "test 3 -gt 2",
        "test -f tracked.txt",
        "2>/dev/null cat tracked.txt",
        "time cat tracked.txt",
    ] {
        assert_allowed(&home, &repository, &chain(step));
    }
}
