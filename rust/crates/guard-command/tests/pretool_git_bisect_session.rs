#![cfg(unix)]
//! A `git bisect` session that names no commit is proven directly, so it
//! stays quiet on a host with no Git sandbox to run it in.

use crate::pretool_git_session_ops::{executable_hook, session};

const WRITE: &str = "native_exact_safe_git_local_write";

#[test]
fn a_bisect_session_naming_no_commit_is_quiet_only_without_programs() {
    let session = session("bisect");
    let at_tree = |command: &str| session.evaluate_at(command, &session.worktree);
    let allowed = |command: &str| {
        let result = at_tree(command);
        assert_eq!(
            (result.minimum_action.as_str(), result.reason_code.as_str()),
            ("allow", WRITE),
            "{command}"
        );
    };
    let unproven = |command: &str| {
        assert_ne!(at_tree(command).reason_code, WRITE, "{command}");
    };
    for command in [
        "git bisect start --term-old working --term-new broken",
        "git bisect start --term-good=fast --term-bad=slow",
        "git bisect start",
        "git bisect reset",
    ] {
        allowed(command);
    }
    // The session reads write nothing and pass as reads on their own.
    for command in ["git bisect terms", "git bisect log"] {
        assert_eq!(at_tree(command).minimum_action, "allow", "{command}");
    }
    for command in [
        "git bisect start HEAD HEAD~1",
        "git bisect start --term-old a --term-old b",
        "git bisect start --term-old --term-new broken",
        "git bisect start --no-checkout",
        "git bisect start --term-old working -- src",
        "git bisect run make test",
        "git bisect reset HEAD~1",
        "git bisect good",
        "git -c core.hooksPath=x bisect reset",
    ] {
        unproven(command);
    }
    executable_hook(&session.primary.join(".git/hooks/post-checkout"));
    for command in ["git bisect reset", "git bisect start"] {
        assert_ne!(at_tree(command).minimum_action, "allow", "{command}");
    }
}
