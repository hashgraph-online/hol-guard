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

/// Most developer machines carry the global filter `git lfs install` writes.
/// Cleanup only removes sources and never binds a path to a filter, so the
/// reads after it keep the proof they get alone. A global attributes file
/// that a removed path holds is the exception.
#[test]
fn a_global_lfs_filter_does_not_hold_reads_after_cleanup() {
    let session = session("ctxstops-lfs");
    let (p, w) = (
        session.primary.display().to_string(),
        session.worktree.display().to_string(),
    );
    std::fs::write(
        session.home.join(".gitconfig"),
        "[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\
         \tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n\
         \trequired = true\n",
    )
    .unwrap();
    for command in [
        format!("git worktree remove {w} && git worktree prune && echo --- && git worktree list && git status --short"),
        format!("git worktree remove {w} && git worktree prune && git worktree list && git branch --list fix/report-lane"),
    ] {
        let result = session.evaluate_at(&command, &session.primary);
        assert_eq!(result.minimum_action, "allow", "{command}: {}", result.reason_code);
    }
    let result = session.evaluate_at("git worktree prune && git worktree list", &session.worktree);
    assert_eq!(result.minimum_action, "allow", "{}", result.reason_code);
    // A dry run deletes nothing, so a stale registration it lists stays for the
    // read that follows.
    let result = session.evaluate_at(
        "git worktree prune --dry-run --verbose && git worktree list",
        &session.worktree,
    );
    assert_eq!(result.minimum_action, "allow", "{}", result.reason_code);
    // An attributes file inside the worktree being removed can bind a path to
    // the filter, and the removal takes it away.
    let attributes = session.worktree.join("global.attributes");
    std::fs::write(&attributes, "* -filter\n").unwrap();
    session.config(&["core.attributesFile", attributes.to_str().unwrap()]);
    let held = format!("git worktree remove {w} && git worktree prune && git status --short");
    let result = session.evaluate_at(&held, &session.primary);
    assert_ne!(result.minimum_action, "allow", "{held}");
    let _ = p;
}

/// Each step is safe against the current config, but deleting a source can
/// expose a setting that an earlier override had disabled.
#[test]
fn cleanup_cannot_invalidate_a_later_git_configuration_proof() {
    use crate::pretool_git_session_ops::git;
    let session = session("ctxstops-config");
    let w = session.worktree.display().to_string();
    let second = session.home.join("example-second");
    git(
        &session.home,
        &session.primary,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "example-second",
            second.to_str().unwrap(),
        ],
    );
    let source = session.worktree.join("safe.cfg");
    std::fs::write(&source, "[core]\n\tfsmonitor = false\n").unwrap();
    git(&session.home, &session.worktree, &["add", "safe.cfg"]);
    git(
        &session.home,
        &session.worktree,
        &["commit", "-qm", "fixture config"],
    );
    session.config(&["core.fsmonitor", "/example/monitor"]);
    session.config(&["include.path", source.to_str().unwrap()]);
    for command in [
        format!("git worktree prune && git worktree remove {w} && git status --short"),
        format!("git worktree remove {w} && git status --short"),
        format!(
            "git worktree remove {w} && git worktree remove {}",
            second.display()
        ),
        format!("git status --short && git worktree remove {w} && git status --short"),
    ] {
        let result = session.evaluate_at(&command, &session.primary);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
    // Unlinking a sibling link can remove the same configuration override.
    let outside = session.home.join("safe-outside.cfg");
    std::fs::write(&outside, "[core]\n\tfsmonitor = false\n").unwrap();
    let link = session.worktree.join("config-link");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    session.config(&["include.path", link.to_str().unwrap()]);
    for command in [
        format!("rm {} && git status --short", link.display()),
        format!(
            "rm {} && git worktree remove {w} && git status --short",
            link.display()
        ),
    ] {
        let result = session.evaluate_at(&command, &session.primary);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}

/// Attribute rules also come from `info/attributes` and the user's default
/// attributes file, which no configuration names. A link in either that points
/// into the worktree being removed loses its rule with the removal.
#[test]
fn cleanup_cannot_remove_an_implicit_attributes_source() {
    let session = session("ctxstops-attrs");
    let w = session.worktree.display().to_string();
    // A configured filter is what an attribute rule can bind a path to.
    std::fs::write(
        session.home.join(".gitconfig"),
        "[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\
         \tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n\
         \trequired = true\n",
    )
    .unwrap();
    let chain = format!("git worktree remove {w} && git status --short");
    let tracked = session.worktree.join("tracked.txt");
    let info = session.primary.join(".git/info");
    let global = session.home.join(".config/git");
    std::fs::create_dir_all(&info).unwrap();
    std::fs::create_dir_all(&global).unwrap();
    for source in [info.join("attributes"), global.join("attributes")] {
        std::fs::write(&source, "*.dat -text\n").unwrap();
        let result = session.evaluate_at(&chain, &session.primary);
        assert_eq!(
            result.minimum_action,
            "allow",
            "{}: {}",
            source.display(),
            result.reason_code
        );
        std::fs::remove_file(&source).unwrap();
        std::os::unix::fs::symlink(&tracked, &source).unwrap();
        let result = session.evaluate_at(&chain, &session.primary);
        assert_ne!(result.minimum_action, "allow", "{}", source.display());
        std::fs::remove_file(&source).unwrap();
    }
}

/// `--no-pager` and `-P` only turn the pager off; the read after cleanup keeps
/// the proof it gets without them.
#[test]
fn a_pager_flag_does_not_hold_a_read_after_cleanup() {
    let session = session("ctxstops-pager");
    let w = session.worktree.display().to_string();
    for read in ["git --no-pager status --short", "git -P status --short"] {
        let command = format!("git worktree remove {w} && {read}");
        let result = session.evaluate_at(&command, &session.primary);
        assert_eq!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}
