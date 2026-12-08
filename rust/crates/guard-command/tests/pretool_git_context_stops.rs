#![cfg(unix)]
//! Git reads chained across a linked worktree and its main checkout, and
//! worktree cleanup chains, settle without a Git execution-context review.

use crate::pretool_git_session_ops::session;

#[test]
fn reads_across_checkouts_with_a_trailing_report_are_allowed() {
    let session = session("ctxstops-reads");
    let (p, w) = (
        session.primary.display().to_string(),
        session.worktree.display().to_string(),
    );
    for command in [
        format!("cd {w} && git status --ignored --short && git log --oneline -3 && cat .git && echo --- && cd {p} && git status --short && ls docs 2>/dev/null; echo \"docs-exit=$?\""),
        format!("cd {w} && git status --short && cd {p} && git status --short; echo \"exit=$?\""),
        format!("cd {w} && cat .git && cd {p} && git status --short; echo \"e=$?\""),
    ] {
        let result = session.evaluate_at(&command, &session.primary);
        assert_eq!(result.minimum_action, "allow", "{command}: {}", result.reason_code);
    }
    for command in [
        format!("cd {w} && git status --short && cd {p} && git status --short; git config core.pager cat"),
        format!("cd {w} && git status --short && cd {p} && git status --short; touch x"),
        format!("cd {w} && cat .git && cd {p} && git status --short; touch x"),
    ] {
        let result = session.evaluate_at(&command, &session.primary);
        assert_ne!(result.minimum_action, "allow", "{command}");
    }
}

#[test]
fn worktree_cleanup_chains_are_allowed() {
    let session = session("ctxstops-cleanup");
    let (p, w) = (
        session.primary.display().to_string(),
        session.worktree.display().to_string(),
    );
    for command in [
        format!("git worktree remove {w} && git worktree prune && git worktree list && git status --short"),
        format!("git worktree remove {w} && git worktree prune && echo --- && git worktree list && git branch --list fix/report-lane && git status --short"),
        format!("cd {p} && git worktree remove {w}"),
    ] {
        let result = session.evaluate_at(&command, &session.primary);
        assert_eq!(result.minimum_action, "allow", "{command}: {}", result.reason_code);
    }
    for command in [
        format!("git worktree remove --force {w} && git worktree prune && git worktree list && git status --short"),
        format!("cd {p} && git worktree remove --force {w}"),
        format!("cd {p} && git config core.pager cat && git worktree remove {w}"),
        "git config core.pager less && git worktree prune && git status --short".to_owned(),
    ] {
        let result = session.evaluate_at(&command, &session.primary);
        assert_ne!(result.minimum_action, "allow", "{command}");
    }
}
