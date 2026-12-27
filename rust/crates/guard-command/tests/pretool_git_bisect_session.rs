#![cfg(unix)]
//! A `git bisect` session that names no commit is proven directly, so it
//! stays quiet on a host with no Git sandbox to run it in.

use crate::pretool_git_session_ops::{executable_hook, git, session};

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
    // The session's commit is read before the chain runs, so a write that
    // could move the branch it names keeps a later checkout reviewed.
    unproven("git branch saved && git bisect reset");
    allowed("git bisect start && git bisect reset");

    // Git pages a builtin under its own `pager.bisect`.
    session.config(&["pager.bisect", "less"]);
    for command in ["git bisect reset", "git bisect terms && git bisect log"] {
        unproven(command);
    }
    session.config(&["pager.bisect", "false"]);
    allowed("git bisect reset");

    executable_hook(&session.primary.join(".git/hooks/post-checkout"));
    for command in ["git bisect reset", "git bisect start"] {
        assert_ne!(at_tree(command).minimum_action, "allow", "{command}");
    }
}

#[test]
fn an_open_session_is_proven_against_the_commit_it_returns_to() {
    let session = session("bisect-open");
    let home = &session.home;
    let primary = &session.primary;
    git(home, primary, &["checkout", "--quiet", "-b", "vendored"]);
    std::fs::write(primary.join("node_modules/pkg/index.js"), "vendored\n").unwrap();
    git(home, primary, &["add", "-f", "node_modules/pkg/index.js"]);
    git(home, primary, &["commit", "--quiet", "-m", "vendored"]);
    git(home, primary, &["checkout", "--quiet", "main"]);
    let state = primary.join(".git/worktrees/app-portal-fix");
    let ignored = session.worktree.join("node_modules/pkg/index.js");
    let at_tree = |command: &str| session.evaluate_at(command, &session.worktree);
    let reason = |command: &str| at_tree(command).reason_code;

    // The session began on `vendored`: `reset` and a new `start` check it
    // out, and that would overwrite the ignored file at the same path.
    std::fs::write(state.join("BISECT_START"), "vendored\n").unwrap();
    std::fs::create_dir_all(ignored.parent().unwrap()).unwrap();
    std::fs::write(&ignored, "local\n").unwrap();
    for command in [
        "git bisect reset",
        "git bisect start",
        "git bisect terms && git bisect reset",
    ] {
        assert_ne!(reason(command), WRITE, "{command}");
    }
    // `terms` and `log` check nothing out, so the ignored file is no reason
    // to hold them.
    assert_eq!(reason("git bisect terms && git bisect log"), WRITE);
    std::fs::remove_file(&ignored).unwrap();
    assert_eq!(reason("git bisect reset"), WRITE);

    // A link at either session file names a file Git would read or print.
    let outside = session.home.join("outside.txt");
    std::fs::write(&outside, "vendored\n").unwrap();
    std::fs::remove_file(state.join("BISECT_START")).unwrap();
    std::os::unix::fs::symlink(&outside, state.join("BISECT_START")).unwrap();
    assert_ne!(reason("git bisect reset"), WRITE);
    std::fs::remove_file(state.join("BISECT_START")).unwrap();
    std::os::unix::fs::symlink(&outside, state.join("BISECT_LOG")).unwrap();
    for command in [
        "git bisect start && git bisect log",
        "git bisect terms && git bisect log && git bisect reset",
    ] {
        assert_ne!(reason(command), WRITE, "{command}");
    }
    std::fs::remove_file(state.join("BISECT_LOG")).unwrap();
    // `terms` prints `BISECT_TERMS` the same way.
    std::os::unix::fs::symlink(&outside, state.join("BISECT_TERMS")).unwrap();
    assert_ne!(reason("git bisect start && git bisect terms"), WRITE);
    std::fs::remove_file(state.join("BISECT_TERMS")).unwrap();
    assert_eq!(
        reason("git bisect start && git bisect log && git bisect reset"),
        WRITE
    );
}
