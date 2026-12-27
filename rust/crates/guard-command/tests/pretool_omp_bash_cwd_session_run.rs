#![cfg(unix)]
//! Oh My Pi 19.3 and later ignore `bash`'s `cwd` argument and run the command
//! in the session directory, so a call naming a directory is judged there too.

use crate::git_helper_fixture::evaluate_pre_tool_envelope_with_context;
use crate::pretool_git_session_ops::{default_controls, executable_hook, git, session, Session};
use serde_json::{json, Value};

fn omp(session: &Session, input: Value) -> (String, String) {
    let result = evaluate_pre_tool_envelope_with_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": input}),
        Some(&default_controls()),
        None,
        session.home.to_str(),
        session.org.to_str(),
    );
    (result.minimum_action, result.reason_code)
}

/// The same command through the eval bridge, which hands `cwd` to the same
/// `bash` tool.
fn bridged(session: &Session, command: &str, cwd: &str) -> (String, String) {
    let code = format!(
        "display(await tool.bash({}));",
        json!({"command": command, "cwd": cwd})
    );
    eval(session, &code)
}

fn eval(session: &Session, code: &str) -> (String, String) {
    let result = evaluate_pre_tool_envelope_with_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name": "eval", "tool_input": {"language": "js", "code": code}}),
        Some(&default_controls()),
        None,
        session.home.to_str(),
        session.org.to_str(),
    );
    (result.minimum_action, result.reason_code)
}

/// A session directory that is a repository ignoring its `build` folder, with
/// a notes file, another repository below it and a scratch folder outside it.
/// Neither of those has a `build` folder. The session directory is its own
/// repository so the verdicts there never depend on where the fixture sits.
fn workspace(label: &str) -> Session {
    let session = session(label);
    git(
        &session.home,
        &session.org,
        &["init", "--quiet", "-b", "main"],
    );
    std::fs::write(session.org.join(".gitignore"), "build/\napp-portal/\n").unwrap();
    git(
        &session.home,
        &session.org,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example-org/portal.git",
        ],
    );
    std::fs::create_dir_all(session.org.join("build/out")).unwrap();
    std::fs::write(session.org.join("build/out/app.js"), "built\n").unwrap();
    std::fs::write(session.org.join("notes.txt"), "notes\n").unwrap();
    std::fs::create_dir_all(session.home.join("scratch")).unwrap();
    session
}

#[test]
fn a_named_directory_cannot_loosen_the_session_directory_verdict() {
    let session = workspace("omp-cwd-session-run");
    for command in ["rm -rf build", "rm -r build/out", "rm notes.txt"] {
        let bare = omp(&session, json!({"command": command}));
        assert_ne!(bare.0, "allow", "{command}: {}", bare.1);
        for cwd in ["app-portal", "./app-portal", "~/scratch", "../scratch"] {
            let named = omp(&session, json!({"command": command, "cwd": cwd}));
            assert_ne!(named.0, "allow", "{cwd}: {command}: {}", named.1);
            // A contained call may be bridged: its own hook contains it.
            if named.0 != "sandbox-required" {
                let named = bridged(&session, command, cwd);
                assert_ne!(named.0, "allow", "eval: {cwd}: {command}: {}", named.1);
            }
        }
    }
}

#[test]
fn a_bridged_call_cannot_loosen_the_session_directory_verdict() {
    let session = workspace("omp-cwd-session-run-eval");
    for cwd in ["app-portal", "~/scratch"] {
        let named = bridged(&session, "rm -rf build", cwd);
        assert_ne!(named.0, "allow", "{cwd}: {}", named.1);
    }
}

#[test]
fn a_stricter_verdict_where_the_call_names_still_stands() {
    let session = workspace("omp-cwd-named-stricter");
    // Allowed in the session directory, contained in the repository below it.
    let bare = omp(&session, json!({"command": "mv notes.txt kept.txt"}));
    assert_eq!(bare.0, "allow", "{}", bare.1);
    let named = omp(
        &session,
        json!({"command": "mv notes.txt kept.txt", "cwd": "app-portal"}),
    );
    assert_ne!(named.0, "allow", "{}", named.1);
}

#[test]
fn a_command_safe_in_both_directories_keeps_its_named_verdict() {
    let session = workspace("omp-cwd-both-safe");
    for (command, cwd) in [
        ("ls", "app-portal"),
        ("ls", "~/scratch"),
        ("git status --short", "app-portal"),
        ("git fetch origin main", "app-portal"),
    ] {
        let named = omp(&session, json!({"command": command, "cwd": cwd}));
        assert_eq!(named.0, "allow", "{cwd}: {command}: {}", named.1);
        let named = bridged(&session, command, cwd);
        assert_eq!(named.0, "allow", "eval: {cwd}: {command}: {}", named.1);
    }
}

#[test]
fn an_unmodeled_directory_still_judges_the_session_run() {
    let session = workspace("omp-cwd-unmodeled-session-run");
    let named = omp(&session, json!({"command": "ls", "cwd": "@app-portal"}));
    assert_eq!(named.0, "review", "{}", named.1);
    assert_eq!(named.1, "native_omp_bash_cwd_review");
    // Containment in the session run never replaces the review.
    let bare = omp(&session, json!({"command": "rm -rf build"}));
    assert_eq!(bare.0, "sandbox-required", "{}", bare.1);
    let named = omp(
        &session,
        json!({"command": "rm -rf build", "cwd": "@app-portal"}),
    );
    assert_eq!(named.0, "review", "{}", named.1);
}

#[test]
fn a_review_where_the_call_names_outranks_containment_in_the_session() {
    let session = workspace("omp-cwd-review-named");
    let bare = omp(&session, json!({"command": "rm -rf build"}));
    assert_eq!(bare.0, "sandbox-required", "{}", bare.1);
    let named = omp(
        &session,
        json!({"command": "rm -rf build", "cwd": "~/scratch"}),
    );
    assert_eq!(named.0, "review", "{}", named.1);
}

#[test]
fn a_review_in_the_session_outranks_containment_where_the_call_names() {
    let session = workspace("omp-cwd-review-session");
    std::fs::write(session.primary.join("link.txt"), "notes\n").unwrap();
    let input = json!({"command": "rm link.txt", "cwd": "app-portal"});
    let named = omp(&session, input.clone());
    assert_eq!(named.0, "sandbox-required", "{}", named.1);
    // The same name in the session directory reaches a sensitive file.
    let ssh = session.home.join(".ssh");
    std::fs::create_dir_all(&ssh).unwrap();
    std::fs::write(ssh.join("config"), "Host fixture\n").unwrap();
    std::os::unix::fs::symlink(ssh.join("config"), session.org.join("link.txt")).unwrap();
    let named = omp(&session, input);
    assert_eq!(named.0, "review", "{}", named.1);
}

#[test]
fn containment_only_the_session_run_needs_is_asked_about_instead() {
    // Guard's contained run would start in `app-portal` and find no sandbox
    // needed there, so the person is asked rather than handed a run that
    // cannot start.
    let session = workspace("omp-cwd-session-containment");
    let bare = omp(&session, json!({"command": "rm -rf build"}));
    assert_eq!(bare.0, "sandbox-required", "{}", bare.1);
    let named = omp(
        &session,
        json!({"command": "rm -rf build", "cwd": "app-portal"}),
    );
    assert_eq!(
        named,
        ("review".to_owned(), "native_omp_bash_cwd_review".to_owned())
    );
}

#[test]
fn a_sensitive_session_verdict_survives_a_tie() {
    let session = workspace("omp-cwd-sensitive-tie");
    let ssh = session.home.join(".ssh");
    std::fs::create_dir_all(&ssh).unwrap();
    std::fs::write(ssh.join("config"), "Host fixture\n").unwrap();
    std::fs::write(session.primary.join("link.txt"), "notes\n").unwrap();
    std::os::unix::fs::symlink(ssh.join("config"), session.org.join("link.txt")).unwrap();
    // Asked about in both directories, but only the session run reads a
    // sensitive file, and later policy treats the two reviews differently.
    for command in ["scp link.txt host:/tmp", "cat link.txt && sudo ls"] {
        let result = evaluate_pre_tool_envelope_with_context(
            "omp",
            "PreToolUse",
            &json!({"tool_name": "bash", "tool_input": {"command": command, "cwd": "app-portal"}}),
            Some(&default_controls()),
            None,
            session.home.to_str(),
            session.org.to_str(),
        );
        assert_ne!(result.minimum_action, "allow", "{command}");
        assert!(
            result.action.sensitive_target,
            "{command}: {}",
            result.reason_code
        );
    }
}

#[test]
fn a_git_step_that_only_fails_in_the_session_does_not_cover_the_rest() {
    // No repository at the session directory, so Git stops there, but the
    // step beside it would still run.
    let session = session("omp-cwd-fetch-and-delete");
    std::fs::create_dir_all(session.org.join("build/out")).unwrap();
    for command in [
        "git fetch origin main && rm -rf build",
        "rm -rf build; git fetch origin main",
    ] {
        let named = omp(&session, json!({"command": command, "cwd": "app-portal"}));
        assert_ne!(named.0, "allow", "{command}: {}", named.1);
    }
}

#[test]
fn a_commit_draft_is_judged_in_the_repository_it_names_alone() {
    // Every host version honors the prelude's `repo` option. The session
    // repository has a hook that would need review for a commit made there.
    let session = workspace("omp-cwd-commit-draft");
    executable_hook(&session.org.join(".git/hooks/pre-commit"));
    let here = eval(
        &session,
        "const d = await commit.draft(); await d.commit('Add report');",
    );
    assert_eq!(here.0, "review", "{}", here.1);
    let named = eval(
        &session,
        "const d = await commit.draft({ repo: 'app-portal' }); await d.commit('Add report');",
    );
    assert_eq!(named.0, "allow", "{}", named.1);
}
