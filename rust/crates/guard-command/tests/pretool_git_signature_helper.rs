use crate::git_helper_fixture as fixture;
use fixture::*;
use serde_json::json;

#[cfg(unix)]
#[test]
fn inline_message_cannot_resolve_a_commit_hook_review() {
    let s = crate::pretool_git_session_ops::session("commit-hooks");
    let hooks = s.home.join("checks");
    crate::pretool_git_session_ops::executable_hook(&hooks.join("commit-msg"));
    std::fs::write(
        s.home.join(".gitconfig"),
        format!("[core]\n hooksPath = {}\n", hooks.display()),
    )
    .unwrap();
    for command in [
        "git commit -m update",
        "git -C . commit -S -m update -m details",
    ] {
        let held = evaluate_pre_tool_envelope_with_context(
            "cursor",
            "PreToolUse",
            &json!({"tool_name":"bash", "tool_input":{"command":command}}),
            Some(&crate::pretool_git_session_ops::default_controls()),
            None,
            s.home.to_str(),
            s.worktree.to_str(),
        );
        assert_eq!(held.minimum_action, "review", "{command}: {}", held.reason);
        assert!(
            held.reason
                .starts_with("Guard could not rule out Git commit hooks."),
            "{command}: {}",
            held.reason
        );
        assert!(!held.reason.contains(hooks.to_str().unwrap()));
    }
    assert_eq!(
        s.evaluate_at("git rev-parse HEAD", &s.worktree)
            .minimum_action,
        "allow"
    );
}

#[cfg(unix)]
#[test]
fn file_message_guidance_preserves_review_and_signing() {
    let s = crate::pretool_git_session_ops::session("message-input");
    s.config(&["gpg.program", "./wrapper"]);
    let controls = crate::pretool_git_session_ops::default_controls();
    let evaluate = |harness: &str, command: &str| {
        evaluate_pre_tool_envelope_with_context(
            harness,
            "PreToolUse",
            &json!({"tool_name":"bash", "tool_input":{"command":command}}),
            Some(&controls),
            None,
            s.home.to_str(),
            s.worktree.to_str(),
        )
    };
    let pin = "-c gpg.format=openpgp -c gpg.program=/usr/bin/gpg";
    for command in [
        format!("git -C . {pin} commit -S -F draft.txt"),
        format!(
            "cd {} && git {pin} commit -S --file notes/body",
            s.worktree.display()
        ),
        "git commit --file=draft.txt".into(),
        "git commit -Fdraft.txt --gpg-sign".into(),
    ] {
        // A host with containment can run the command in its sandbox.
        // Exercise the review path even on those machines via a non-routing hook.
        let omp = evaluate("omp", &command);
        if omp.minimum_action == "sandbox-required" {
            assert_eq!(omp.reason_code, "native_workspace_containment_required");
        } else {
            assert_eq!(
                omp.minimum_action, "review",
                "{command}: {}",
                omp.reason_code
            );
            assert!(omp
                .reason
                .starts_with(guard_command::pretool::GIT_MESSAGE_FILE));
        }
        let result = evaluate("cursor", &command);
        assert_eq!(
            result.minimum_action, "review",
            "{command}: {}",
            result.reason_code
        );
        assert!(
            result
                .reason
                .starts_with(guard_command::pretool::GIT_MESSAGE_FILE),
            "{command}: {}",
            result.reason
        );
        assert!(!result.reason.contains("draft.txt"));
    }
    for command in [
        "git commit -F -",
        "git commit -m '-F draft.txt'",
        "git commit -F draft.txt --no-verify",
        "git commit -F draft.txt && git push",
        "git -c core.hooksPath=other commit -F draft.txt",
    ] {
        assert!(
            !evaluate("cursor", command)
                .reason
                .starts_with(guard_command::pretool::GIT_MESSAGE_FILE),
            "{command}"
        );
    }
}

#[cfg(unix)]
#[test]
fn staged_summary_does_not_start_configured_diff_helpers() {
    let s = crate::pretool_git_session_ops::session("staged-summary");
    s.config(&["diff.external", "./external"]);
    s.config(&["diff.example.textconv", "./converter"]);
    let evaluate = |command: &str| s.evaluate_at(command, &s.worktree);
    assert_ne!(evaluate("git diff --cached --stat").minimum_action, "allow");
    assert_eq!(
        evaluate("git diff --no-ext-diff --no-textconv --cached --stat").minimum_action,
        "allow"
    );
}

#[cfg(unix)]
#[test]
fn pinned_openpgp_commit_leaves_the_repository_wrapper_unused() {
    let s = crate::pretool_git_session_ops::session("pinned-openpgp");
    std::fs::write(s.home.join(".gitconfig"), "[alias]\ncommit = !./unused\n").unwrap();
    s.config(&["gpg.program", "./wrapper"]);
    s.config(&["gpg.format", "ssh"]);
    s.config(&["gpg.openpgp.program", "./another-wrapper"]);
    let Some(program) = [
        "/usr/bin/gpg",
        "/opt/homebrew/bin/gpg",
        "/usr/local/bin/gpg",
    ]
    .into_iter()
    .find(|path| std::path::Path::new(path).is_file()) else {
        return;
    };
    let pin = format!("-c gpg.format=openpgp -c gpg.program={program}");
    let evaluate = |command: &str| s.evaluate_at(command, &s.worktree);
    s.config(&["log.showSignature", "true"]);
    assert_ne!(evaluate("git log -1 --format=%H").minimum_action, "allow");
    assert_eq!(evaluate("git rev-parse HEAD").minimum_action, "allow");
    let cd = format!("cd {}", s.worktree.display());
    let routed = format!("{cd} && git {pin} commit -S -m update -m 'one; two'");
    for command in [
        routed.clone(),
        format!("{routed} -m third -m fourth 2>&1 | tail -4"),
        format!("git {pin} commit -S -m update | head -n 8 | tail -n 2"),
        format!("git -C {} {pin} commit --gpg-sign -m update 2>&1 | tail -1", s.worktree.display()),
        format!("{cd} && git -c gpg.openpgp.program={program} -c gpg.format=openpgp commit --gpg-sign --message update"),
        format!("git {pin} commit -S -m update"),
        format!("git -c gpg.openpgp.program={program} -c user.name=Agent -c gpg.format=openpgp commit -m update -S"),
        format!(
            "git -C {} {pin} commit --gpg-sign -m update",
            s.worktree.display()
        ),
    ] {
        let result = evaluate(&command);
        assert_eq!(
            result.minimum_action, "allow",
            "{command}: {} {}",
            result.reason_code, result.reason
        );
    }
    for command in [
        "git commit -S -m update".to_owned(),
        format!("git -c gpg.program={program} commit -S -m update"),
        format!("git -c gpg.format=openpgp -c gpg.OpenPGP.program={program} commit -S -m update"),
        format!("git {pin} -c gpg.program=./wrapper commit -S -m update"),
        format!("git {pin} -c gpg.format=ssh commit -S -m update"),
        format!("git {pin} commit -S --no-gpg-sign -m update"),
        format!("git {pin} commit -S --no-verify -m update"),
        format!("git {pin} commit -S -m update && git commit -S -m second"),
        format!("{cd} ; git {pin} commit -S -m update"),
        format!("{cd} || git {pin} commit -S -m update"),
        format!("{cd} | git {pin} commit -S -m update"),
        format!("{cd} && git -C . {pin} commit -S -m update"),
        format!("{cd} && git {pin} commit -S --no-verify -m update"),
        format!("{routed} && git commit -S -m second"),
        format!("{routed} | tail -1 .git/config"),
        format!("{routed} | tail -1 && git commit -S -m second"),
        format!("{routed} | git commit -S -m second"),
        format!("{routed} 2> .git/config | tail -1"),
        format!("git {pin} -c gpg.program=./wrapper commit -S -m update 2>&1 | tail -4"),
        format!("{cd} && git {pin} -c gpg.program=./wrapper commit -S -m update"),
        "git -c gpg.format=openpgp -c gpg.program=/usr/bin/env commit -S -m update".to_owned(),
    ] {
        assert_ne!(evaluate(&command).minimum_action, "allow", "{command}");
    }
    s.config(&["gpg.format", "openpgp"]);
    let held = evaluate("git commit -S -m update");
    assert_ne!(held.minimum_action, "allow");
    assert!(
        held.reason.contains("gpg.format=openpgp"),
        "{}",
        held.reason
    );
    s.config(&["alias.commit", "!./wrapper"]);
    assert!(!evaluate("git commit -S -m update")
        .reason
        .contains("gpg.format=openpgp"));
    assert_ne!(
        evaluate(&format!("git {pin} commit -S -m update")).minimum_action,
        "allow"
    );
    s.config(&["--unset-all", "alias.commit"]);
    let hooks = s.home.join("checks");
    crate::pretool_git_session_ops::executable_hook(&hooks.join("commit-msg"));
    s.config(&["core.hooksPath", hooks.to_str().unwrap()]);
    let held = evaluate(&format!("{routed} 2>&1 | tail -4"));
    assert_ne!(held.minimum_action, "allow");
    assert!(held.reason.contains("Git commit hooks"), "{}", held.reason);
    s.config(&["--unset-all", "core.hooksPath"]);
    s.config(&["core.fsmonitor", "./monitor"]);
    assert_ne!(evaluate(&routed).minimum_action, "allow");
    assert_ne!(
        evaluate(&format!("{routed} 2>&1 | tail -4")).minimum_action,
        "allow"
    );
    assert_ne!(
        evaluate(&format!("git {pin} commit -S -m update")).minimum_action,
        "allow"
    );
}

const SIGNATURE_READS: [&str; 3] = [
    "git log -1 --format='%h | %an <%ae> | %cn <%ce> | %G? | %s'",
    "git log -1 --show-signature --format='%h | %G? | %GS'",
    "git show --no-patch --format=%GK HEAD",
];

/// A Git the probe already trusts stands in for a verification program in a
/// trusted install location; the decision never starts it.
fn trusted_program() -> std::path::PathBuf {
    let name = if cfg!(windows) { "git.exe" } else { "git" };
    std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|directory| directory.join(name))
        .find(|candidate| candidate.is_file())
        .map(|candidate| std::fs::canonicalize(candidate).unwrap())
        .unwrap()
}

#[test]
fn a_signature_read_is_admitted_only_when_the_user_chose_the_program() {
    let root = std::env::temp_dir().join(format!("guard-git-signature-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let _cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let repository = root.join("repository");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&repository).unwrap();
    assert!(std::process::Command::new("git")
        .args(["init", "--quiet"])
        .arg(&repository)
        .status()
        .unwrap()
        .success());
    let enabled = github_controls("enabled");
    let program = trusted_program();
    let program = program.to_string_lossy().replace('\\', "/");
    let decide = |harness: &str, command: &str| {
        evaluate_pre_tool_envelope_with_context(
            harness,
            "PreToolUse",
            &json!({"tool_name":"bash", "tool_input":{"command":command}}),
            Some(&enabled),
            None,
            home.to_str(),
            repository.to_str(),
        )
    };
    let user_settings = [
        String::new(),
        format!("[gpg]\n\tformat = ssh\n[gpg \"ssh\"]\n\tprogram = {program}\n"),
        format!("[gpg]\n\tprogram = {program}\n"),
    ];
    for harness in ["omp", "zcode"] {
        for settings in &user_settings {
            std::fs::write(home.join(".gitconfig"), settings).unwrap();
            for command in SIGNATURE_READS {
                let result = decide(harness, command);
                assert_eq!(
                    result.decision, "allow",
                    "{harness}: {settings:?}: {command}"
                );
            }
        }
        // A program in a temporary directory, or one Git looks up from the
        // directory it runs in, is not a program the probe can place.
        for settings in [
            "[gpg]\n\tprogram = /tmp/synthetic-never-execute\n",
            "[gpg \"ssh\"]\n\tprogram = bin/synthetic-signer\n",
        ] {
            std::fs::write(home.join(".gitconfig"), settings).unwrap();
            for command in SIGNATURE_READS {
                let result = decide(harness, command);
                assert_ne!(
                    result.decision, "allow",
                    "{harness}: {settings:?}: {command}"
                );
            }
        }
        std::fs::write(home.join(".gitconfig"), "").unwrap();
        // The command line may not choose the program or its format.
        for command in [
            format!("git -c gpg.program={program} log -1 --show-signature"),
            "git -c gpg.format=ssh log -1 --format=%G?".to_owned(),
        ] {
            let result = decide(harness, &command);
            assert_ne!(result.decision, "allow", "{harness}: {command}");
        }
        // Nor may the repository, even when it names the user's own program.
        for (key, value) in [("gpg.program", program.as_str()), ("gpg.format", "ssh")] {
            assert!(std::process::Command::new("git")
                .arg("-C")
                .arg(&repository)
                .args(["config", key, value])
                .status()
                .unwrap()
                .success());
            for command in SIGNATURE_READS {
                let result = decide(harness, command);
                assert_ne!(result.decision, "allow", "{harness}: {key}: {command}");
            }
            assert!(std::process::Command::new("git")
                .arg("-C")
                .arg(&repository)
                .args(["config", "--unset", key])
                .status()
                .unwrap()
                .success());
        }
        let clean = decide(harness, SIGNATURE_READS[0]);
        assert_eq!(clean.decision, "allow", "{harness}: settings removed");
    }
}
