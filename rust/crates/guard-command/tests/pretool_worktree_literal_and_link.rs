#![cfg(unix)]
//! A literal directory saved in a shell variable before `git worktree add`,
//! and a dependency link made from inside a fresh linked worktree.

use crate::pretool_git_session_ops::session;

fn action(
    session: &crate::pretool_git_session_ops::Session,
    command: &str,
    cwd: &std::path::Path,
) -> String {
    let result = session.evaluate_at(command, cwd);
    format!("{} {}", result.minimum_action, result.reason_code)
}

/// `worktree="../x"; git worktree add -b x "$worktree"` runs the same add as
/// the literal `git worktree add -b x ../x`, after an optional strict-mode
/// `set`. Git cannot set a shell variable, so the word `worktree` in its
/// arguments does not stop the substitution.
#[test]
fn literal_variable_worktree_add_is_the_literal_add() {
    let session = session("wt-literal");
    let primary = session.primary.clone();
    for command in [
        r#"set -e; worktree="../lane-a"; git worktree add -b lane-a "$worktree""#,
        r#"worktree="../lane-b"; git worktree add -b lane-b "$worktree""#,
        "worktree=../lane-c; git worktree add -b lane-c $worktree",
        r#"set -euo pipefail; wt="../app-portal-lane"; git worktree add -b lane-d "$wt""#,
        r#"set -e; worktree="../lane-chain"; git worktree add -b lane-chain "$worktree" && cd "$worktree" && git status --short"#,
    ] {
        let got = action(&session, command, &primary);
        assert!(got.starts_with("allow "), "{command}: {got}");
    }
    for command in [
        r#"set -a; worktree="../lane-e"; git worktree add -b lane-e "$worktree""#,
        r#"worktree="../lane-h"; git worktree add -b lane-h "$worktree"; git config core.pager cat"#,
        r#"worktree="/etc"; git worktree add -b lane-i "$worktree""#,
        r#"read worktree; git worktree add -b lane-j "$worktree""#,
        r#"worktree="../lane-k"; echo worktree; git worktree add -b lane-k "$worktree""#,
        "GIT_DIR=../x; git worktree add -b lane-g ../lane-g",
    ] {
        let got = action(&session, command, &primary);
        assert!(!got.starts_with("allow "), "{command}: {got}");
    }
}

/// `cd <linked worktree> && ln -s <main checkout>/node_modules node_modules
/// && ls -la` shares the main checkout's dependencies with a fresh worktree.
/// The `cd` runs before the link, so the chain is the same as running it from
/// inside the worktree. Links out of the repository, forced links, a later
/// `cd`, a removal or a redirect keep their review.
#[test]
fn linking_dependencies_into_a_linked_worktree_after_cd() {
    let session = session("wt-link");
    let primary = session.primary.clone();
    std::fs::create_dir_all(primary.join("node_modules/pkg")).unwrap();
    let (p, w) = (
        primary.display().to_string(),
        session.worktree.display().to_string(),
    );
    for command in [
        format!("cd {w} && ln -s ../org/app-portal/node_modules node_modules && ls -la"),
        format!("cd {w} && ln -s {p}/node_modules node_modules && ls -la node_modules"),
        format!("cd {w} && ln -s ../org/app-portal/node_modules node_modules && echo ok"),
    ] {
        for cwd in [&primary, &session.org] {
            let got = action(&session, &command, cwd);
            assert!(got.starts_with("allow "), "{command}: {got}");
        }
    }
    let other = session.org.join("independent");
    std::fs::create_dir_all(other.join("deps")).unwrap();
    crate::pretool_git_session_ops::git(&session.home, &other, &["init", "--quiet"]);
    let other = other.display();
    for command in [
        format!("cd {other} && ln -s {other}/deps shared && ls -la"),
        format!("cd {w} && ln -s /etc node_modules && ls -la"),
        format!("cd {w} && ln -sf ../org/app-portal/node_modules node_modules && ls -la"),
        format!(
            "cd {w} && ln -s ../org/app-portal/node_modules node_modules && rm -rf node_modules"
        ),
        format!(
            "cd {w} && ln -s ../org/app-portal/node_modules node_modules && ls -la > notes.txt"
        ),
        format!("cd {w}; ln -s ../org/app-portal/node_modules node_modules && ls -la"),
        format!("cd {w} && ln -s ../org/app-portal/node_modules node_modules && cd .. && ls -la"),
        format!("cd /etc && ln -s {p}/node_modules node_modules && ls -la"),
        format!("cd {w} && ln -s {p}/.git/config node_modules && ls -la"),
        // A read after the link resolves through it at run time.
        format!("cd {w} && ln -s {p}/node_modules node_modules && cat node_modules/report.txt"),
        format!("cd {w} && ln -s {p}/node_modules node_modules && head -5 node_modules/a.txt"),
    ] {
        let got = action(&session, &command, &primary);
        assert!(!got.starts_with("allow "), "{command}: {got}");
    }
}
