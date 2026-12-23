#![cfg(unix)]
//! A `&&` chain that commits work, pushes it and opens a pull request runs
//! without review only when every step keeps the proof it has on its own.
//! This binary registers a push verdict, so it runs in its own process.
#[path = "../../../test_support/unique_nanos.rs"]
mod unique_nanos;

#[path = "support/git_helper_fixture.rs"]
#[allow(dead_code)]
mod git_helper_fixture;

#[path = "support/git_publish_fixture.rs"]
#[allow(dead_code)]
mod git_publish_fixture;

use git_helper_fixture::evaluate_with_node;
use git_publish_fixture::{controls, repository, verdict, Repository};
use guard_command::pretool::install_git_push_verdict;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;

const PUBLISH: &str = "native_exact_safe_git_publish_chain";
const WRITE: &str = "native_exact_safe_git_local_write";

#[test]
fn a_chain_of_proven_steps_publishes_without_review() {
    install_git_push_verdict(verdict);
    let repository = repository("allow");
    let allow = |command: &str| {
        assert_eq!(
            repository.decision(command),
            ("allow".to_owned(), PUBLISH.to_owned()),
            "{command}"
        );
    };
    // A static proposal alone is allowed by its GitHub permission.
    assert_eq!(
        repository.decision("gh pr create --title 'Add guide' --body 'Adds a guide.'"),
        (
            "allow".to_owned(),
            "native_command_explicit_permission_allow".to_owned()
        )
    );
    repository.asked();
    allow(concat!(
        "git checkout -b add-contributing && git add CONTRIBUTING.md && ",
        "git commit -m \"Add CONTRIBUTING.md\" && git push -u origin add-contributing && ",
        "gh pr create --title \"Add CONTRIBUTING.md\" --body \"Adds a contributor guide.\"",
    ));
    assert_eq!(repository.asked(), [("add-contributing".to_owned(), true)]);
    allow("git switch -c feat/guide && git add . && git commit -am 'docs: guide' && git push origin HEAD");
    assert_eq!(repository.asked(), [("feat/guide".to_owned(), true)]);
    allow("git add -A && git commit -m 'docs: guide' && git push -u origin main");
    assert_eq!(repository.asked(), [("main".to_owned(), false)]);
    allow("git push -u origin main && gh pr create --title Guide --body Guide");
    assert_eq!(repository.asked(), [("main".to_owned(), false)]);
    // A proposal after local writes needs no push in the same chain.
    allow("git add . && git commit -m guide && gh pr create --title Guide --body Guide");
    assert!(repository.asked().is_empty());
    // A leading `cd` into a linked worktree of the checkout keeps its proof.
    let worktree = repository.worktree.display();
    let command = format!(
        "cd {worktree} && git add notes.md && git commit -m notes && git push origin fix/lane"
    );
    let result = repository.evaluate_with(&command, &repository.home, &controls("default"));
    assert_eq!(
        (result.minimum_action.as_str(), result.reason_code.as_str()),
        ("allow", PUBLISH),
        "{command}"
    );
}

#[test]
fn any_unproven_step_or_connector_keeps_the_review() {
    install_git_push_verdict(verdict);
    let repository = repository("review");
    let allowed: Vec<_> = [
        // Connectors other than `&&` run later steps after a failed one.
        "git checkout -b b1 && git add . && git commit -m x; git push origin b1",
        "git checkout -b b1 && git commit -m x || git push origin b1",
        "git add . && git commit -m x && git push origin main | tail -1",
        "git add . && git commit -m x && git push origin main & gh pr create --title T --body B",
        // The push must send the branch the chain checks out, once.
        "git checkout -b b1 && git push origin other",
        "git checkout -b b1 && git checkout -b b2 && git push origin HEAD",
        "git push origin main && git checkout -b b2",
        "git add . && git commit -m x && git push origin main && git push origin main",
        "git add . && git commit -m x && git -C . push origin main",
        "git add . && git commit -m x && git push -f origin main",
        "git add . && git commit -m x && git push origin HEAD:refs/heads/release",
        "git add . && git commit -m x && git push upstream main",
        "git checkout -b refused && git push origin refused",
        // Only Git itself is resolved and run by the push proof.
        "perl push origin main",
        "git add . && git commit -m x && perl push origin main",
        "git checkout -b feat && git add . && git commit -m x && perl push origin feat",
        "git add . && git commit -m x && env -C ../other git push origin main",
        "git add . && git commit -m x && env -i git push origin main",
        "git add . && git commit -m x && env -u HOME git push origin main",
        "git add . && git commit -m x && env -S 'git push' origin main",
        // A proposal follows the push of the work it proposes.
        "git add . && git commit -m x && gh pr create --title T --body B && git push origin main",
        "git checkout -b b1 origin/main && git push origin b1",
        // A rename or a switch would change what a push of `HEAD` sends.
        "git branch -m b1 && git push origin HEAD",
        "git checkout -b b1 && git branch -m b2 && git push origin HEAD",
        "git switch fix/lane && git push origin HEAD",
        "git add . && git commit -m x && GIT_SSH_COMMAND=id git push origin main",
        // Every other step still needs its own proof.
        "git add -f . && git commit -m x && git push origin main",
        "git add . && npm publish && git push origin main",
        "git add . && git commit -m x && git push origin main && gh pr create --title \"$(id)\" --body B",
        "git add . && git commit -m x && git push origin main && gh pr merge 1 --squash",
        "git add . && git commit -m x && git push origin main && gh repo create app --public --source . --push",
        "git add . && git commit -m x && git push origin main && gh pr create --title T --body B > out.txt",
    ]
    .into_iter()
    .filter(|command| repository.decision(command).0 == "allow")
    .collect();
    assert!(allowed.is_empty(), "allowed without review: {allowed:#?}");
    // A proposal the user's controls disable never rides along.
    let disabled = repository.evaluate_with(
        "git add . && git commit -m x && git push origin main && gh pr create --title T --body B",
        &repository.primary,
        &controls("disabled"),
    );
    assert_ne!(disabled.minimum_action, "allow");
    // A commit hook keeps the whole chain under review.
    let hook = repository.primary.join(".git/hooks/pre-commit");
    std::fs::write(&hook, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (action, _) = repository.decision("git add . && git commit -m x && git push origin main");
    assert_ne!(action, "allow");
}

#[test]
fn checks_before_a_proven_publish_run_contained_then_publish() {
    install_git_push_verdict(verdict);
    let repository = repository("checks");
    let command = concat!(
        "node --input-type=module -e \"console.log('guide')\" && ",
        "git checkout -b add-guide && git add CONTRIBUTING.md && ",
        "git commit -m \"Add guide\" && git push -u origin add-guide",
    );
    let result = repository.evaluate_with(command, &repository.primary, &controls("default"));
    assert_eq!(
        result.reason_code, "native_workspace_containment_required",
        "{command}"
    );
    assert!(
        result.reason.contains("then runs the Git steps"),
        "{}",
        result.reason
    );
    // The Git steps must pass on their own, joined by `&&` alone.
    for command in [
        "node -e \"console.log(1)\" && git checkout -b refused && git push origin refused",
        "node -e \"console.log(1)\" && git add -f . && git commit -m x && git push origin main",
        "node -e \"console.log(1)\" && git add . ; git push origin main",
        "node -e \"console.log(1)\" && git push upstream main",
    ] {
        let result = repository.evaluate_with(command, &repository.primary, &controls("default"));
        assert_ne!(result.minimum_action, "allow", "{command}");
        assert!(
            !result.reason.contains("then runs the Git steps"),
            "{command}"
        );
    }
}

/// Evaluates `command` in the primary checkout for an Oh My Pi session whose
/// environment also carries `names`.
fn in_session(
    repository: &Repository,
    command: &str,
    names: &[&str],
) -> guard_contracts::PreToolResultV1 {
    let home = repository.home.to_str().unwrap();
    let mut environment_names: Vec<String> = ["PATH", "HOME", "GIT_CONFIG_NOSYSTEM"]
        .into_iter()
        .chain(names.iter().copied())
        .map(str::to_owned)
        .collect();
    environment_names.sort();
    let context = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names,
        environment_digest: "0".repeat(64),
        home: Some(home.to_owned()),
        git_pager_disabled: false,
        pager_disabled: false,
        xdg_config_home: None,
        git_config_no_system: true,
        ..Default::default()
    };
    guard_command::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&controls("default")),
        None,
        guard_command::pretool::PathContext {
            literal_words: &[],
            guard_home: None,
            home_dir: Some(home),
            cwd: repository.primary.to_str(),
            cdpath_unset: false,
            rustup_override_absent: false,
            go_toolchain_inert: false,
            cargo_config_inert: false,
            cargo_compiler_inert: false,
            npm_config_inert: false,
            pip_config_inert: false,
            python_environment_inert: false,
            perl_environment_inert: false,
            shell_home_matches: false,
            ripgrep_config_absent: false,
            gem_config_absent: false,
            http_config_absent: false,
            openssl_config_absent: false,
            ffreport_absent: false,
            psql_environment: Default::default(),
            creates_nothing: false,
        },
        Some(&context),
    )
}

/// A session behind a TLS-inspecting proxy names the proxy's certificate
/// authority for Git and every other client. That chooses who may sign for
/// GitHub and runs nothing, so the chain keeps its proof; settings that
/// present a client identity, loosen verification or run a program do not.
#[test]
fn a_session_certificate_anchor_keeps_the_publish_chain_proof() {
    install_git_push_verdict(verdict);
    let repository = repository("anchor");
    let anchors = [
        "GIT_SSL_CAINFO",
        "GIT_SSL_CAPATH",
        "SSL_CERT_FILE",
        "CURL_CA_BUNDLE",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
    ];
    let publish = concat!(
        "git checkout -b add-contributing && git add CONTRIBUTING.md && ",
        "git commit -m \"Add CONTRIBUTING.md with setup and contribution guidelines\" && ",
        "git push -u origin add-contributing",
    );
    let result = in_session(&repository, publish, &anchors);
    assert_eq!(
        (result.minimum_action.as_str(), result.reason_code.as_str()),
        ("allow", PUBLISH),
        "{result:?}"
    );
    for command in [
        "git checkout -b b1 && git add . && git commit -m x && git push -u origin other",
        "git checkout -b b1 && git add . && git commit -m x && git push -u upstream b1",
        "git checkout -b refused && git add . && git commit -m x && git push origin refused",
        "git checkout -b b1 && git add -f . && git commit -m x && git push origin b1",
        "git checkout -b b1 && git add . && git -c core.fsmonitor=./mon commit -m x && git push origin b1",
        "git checkout -b b1 && GIT_SSL_CAINFO=/tmp/ca.pem git push origin b1",
    ] {
        let result = in_session(&repository, command, &anchors);
        assert_ne!(result.minimum_action, "allow", "{command}");
    }
    for name in [
        "GIT_SSL_NO_VERIFY",
        "GIT_SSL_CERT",
        "GIT_SSL_KEY",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
        "GIT_PROXY_COMMAND",
        "GIT_EXEC_PATH",
        "GIT_DIR",
    ] {
        let result = in_session(&repository, publish, &["GIT_SSL_CAINFO", name]);
        assert_ne!(result.minimum_action, "allow", "{name}");
    }
}

impl Repository {
    /// As [`Repository::decision`], for a call with no workspace sandbox:
    /// `workspace_contained::host_eligible` leaves a Cursor `bash` call out,
    /// so the containment route never runs and the proof here is the only one
    /// that can settle a local Git write.
    fn unsandboxed(&self, command: &str) -> (String, String) {
        let result = evaluate_with_node(
            "cursor",
            "PreToolUse",
            &json!({"tool_name":"bash", "tool_input":{"command":command}}),
            Some(&controls("default")),
            &self.home,
            self.primary.to_str(),
        );
        (result.minimum_action, result.reason_code)
    }
}

/// An index-only `git reset` or `git restore --staged` is a proven local
/// write on a host without a workspace sandbox, where `workspace_git_keeps_work`
/// never sees the command. Every form that writes the working tree keeps its
/// review there, and so does a reset before a push: the reset moves the branch
/// after the verdict judged what the push would send.
#[test]
fn an_index_only_reset_or_restore_settles_without_a_sandbox() {
    install_git_push_verdict(verdict);
    let repository = repository("unsandboxed");
    for command in [
        "git reset --soft HEAD~1",
        "git restore --staged tracked.txt",
    ] {
        assert_eq!(
            repository.unsandboxed(command),
            ("allow".to_owned(), WRITE.to_owned()),
            "{command}"
        );
    }
    for command in [
        "git reset --hard",
        "git restore tracked.txt",
        "git restore --staged --worktree tracked.txt",
        "git reset --soft HEAD~1 && git push origin main",
    ] {
        assert_ne!(repository.unsandboxed(command).0, "allow", "{command}");
    }
    repository.asked();
}
