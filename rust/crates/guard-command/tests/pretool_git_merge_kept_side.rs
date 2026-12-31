#![cfg(unix)]

//! `merge.<name>.driver = true` keeps the current side of a file. Git looks
//! that `true` up on the search path itself, so a merge, a merge preview and a
//! pull stay quiet with it only while the first one found is the system's.

use crate::pretool_git_merge_integration::{
    assert_allowed, assert_reviewed, configured, reason, sibling, LOCAL_WRITE,
};
use crate::pretool_git_session_ops::{default_controls, executable_hook, Session};
use serde_json::json;
use std::path::Path;

/// The action for `command` in a session whose search path is `path`.
fn action_on(session: &Session, command: &str, cwd: &Path, path: String) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path,
        environment_names: ["GIT_CONFIG_NOSYSTEM", "HOME", "PATH"]
            .map(str::to_owned)
            .to_vec(),
        environment_digest: "0".repeat(64),
        home: session.home.to_str().map(str::to_owned),
        git_config_no_system: true,
        ..Default::default()
    };
    guard_command::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "codex",
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&default_controls()),
        None,
        guard_command::pretool::PathContext {
            home_dir: session.home.to_str(),
            cwd: cwd.to_str(),
            ..Default::default()
        },
        Some(&environment),
    )
    .minimum_action
}

/// The driver that keeps the current side of a file starts nothing, and a
/// merge that stops before its commit signs none.
#[test]
fn a_keep_this_side_driver_and_an_uncommitted_merge_stay_local_writes() {
    let (session, service) = sibling("merge-keep-driver");
    let cwd = session.primary.clone();
    let sib = service.display();
    let merge = format!("git -C {sib} merge origin/main --no-edit");
    let pick = format!("git -C {sib} cherry-pick 36b51d1428");
    let rebase = format!("git -C {sib} rebase origin/main");
    let uncommitted = format!("git -C {sib} merge --no-commit --no-ff origin/main");
    let fast_forward = format!("git -C {sib} merge --ff-only origin/main");
    configured(&session, &service, "merge.ours.driver", Some("true"));
    for command in [&merge, &pick, &rebase, &uncommitted] {
        assert_allowed(&session, command, &cwd, LOCAL_WRITE);
    }
    assert!(reason(&session, &fast_forward, &cwd).is_some());
    configured(&session, &service, "commit.gpgsign", Some("true"));
    assert_allowed(&session, &uncommitted, &cwd, LOCAL_WRITE);
    assert!(reason(&session, &fast_forward, &cwd).is_some());
    for command in [
        merge.clone(),
        pick,
        rebase,
        format!("git -C {sib} merge --no-commit --commit origin/main"),
        format!("{uncommitted} && {merge}"),
        format!("git -C {sib} merge --ff-only --no-ff origin/main"),
    ] {
        assert_reviewed(&session, &command, &cwd);
    }
    configured(&session, &service, "commit.gpgsign", None);
    for (key, value) in [
        ("merge.ours.driver", "true; id"),
        ("merge.verifySignatures", "true"),
        ("filter.fixture.smudge", "id"),
        ("gpg.program", "/tmp/gpg"),
    ] {
        configured(&session, &service, key, Some(value));
        assert_reviewed(&session, &uncommitted, &cwd);
        configured(&session, &service, key, None);
    }
    // A repository's copy of the user's own signing program chooses nothing.
    let global = session.home.join(".gitconfig");
    let own = std::fs::read_to_string(&global).unwrap_or_default();
    std::fs::write(&global, format!("{own}\n[gpg]\n\tprogram = gpg\n")).unwrap();
    configured(&session, &service, "gpg.program", Some("gpg"));
    assert_allowed(&session, &uncommitted, &cwd, LOCAL_WRITE);
    configured(&session, &service, "gpg.program", Some("./gpg"));
    assert_reviewed(&session, &uncommitted, &cwd);
    configured(&session, &service, "gpg.program", None);
    let hook = service.join(".git/hooks/pre-merge-commit");
    executable_hook(&hook);
    assert_reviewed(&session, &uncommitted, &cwd);
    std::fs::remove_file(hook).unwrap();
}

#[test]
fn a_planted_true_keeps_the_review_of_everything_a_merge_driver_runs_in() {
    let (session, service) = sibling("merge-planted-true");
    let system = std::env::var("PATH").unwrap();
    let planted = service.join("bin");
    std::fs::create_dir_all(&planted).unwrap();
    executable_hook(&planted.join("true"));
    let paths = [
        format!("{}:{system}", planted.display()),
        // Git reads a relative entry from the directory it runs in.
        format!("bin:{system}"),
        format!("nowhere:{system}"),
    ];
    let sib = service.display();
    let primary = &session.primary;
    let commands = [
        (format!("git -C {sib} merge origin/main --no-edit"), primary),
        (
            format!("git -C {sib} merge --no-commit --no-ff origin/main"),
            primary,
        ),
        (format!("git -C {sib} cherry-pick 36b51d1428"), primary),
        (format!("git -C {sib} rebase origin/main"), primary),
        (
            "git merge-tree --write-tree HEAD origin/main".to_owned(),
            &service,
        ),
        ("git merge --ff-only origin/main".to_owned(), &service),
    ];
    configured(&session, &service, "merge.ours.driver", Some("true"));
    for (command, cwd) in &commands {
        assert_eq!(
            action_on(&session, command, cwd, system.clone()),
            "allow",
            "{command}"
        );
        for path in &paths {
            assert_ne!(
                action_on(&session, command, cwd, path.clone()),
                "allow",
                "{command}"
            );
        }
    }
}
