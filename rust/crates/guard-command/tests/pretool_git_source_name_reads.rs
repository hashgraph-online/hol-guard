#![cfg(unix)]
//! Git reads of a committed source file whose name carries a credential
//! word, such as `src/password-reset-email.tsx`. `cat` of the same file is
//! already allowed because the word names code; `git show`, `log`, `diff`,
//! `blame` and `cat-file` read the same file and get the same answer.
//! Credential-family files, globs, configured pagers and piped shells keep
//! their review.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;

const SOURCES: [&str; 3] = [
    "src/password-reset-email.tsx",
    "src/secrets_manager.ts",
    "src/auth/api_key_loader.py",
];

fn git(directory: &Path, arguments: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(directory)
        .args(arguments)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .status()
        .unwrap();
    assert!(status.success(), "git {arguments:?}");
}

/// Two committed repositories under a non-repository parent, each holding
/// the credential-named sources and a committed `.env` and
/// `config/credentials.json`.
fn home() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-git-source-name-reads")
        .join(format!(
            "home-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    let home = root.join("home");
    for name in ["app", "api"] {
        let project = home.join("org").join(name);
        for file in SOURCES
            .iter()
            .copied()
            .chain([".env", "config/credentials.json", "README.md"])
        {
            let path = project.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "export const label = 'copy';\n").unwrap();
        }
        git(&project, &["init", "--quiet", "--initial-branch=main"]);
        git(&project, &["config", "user.name", "Fixture"]);
        git(
            &project,
            &["config", "user.email", "fixture@example.invalid"],
        );
        git(&project, &["add", "."]);
        git(&project, &["commit", "--quiet", "-m", "Synthetic baseline"]);
    }
    std::fs::canonicalize(home).unwrap()
}

fn classify(home: &Path, harness: &str, command: &str) -> guard_contracts::PreToolResultV1 {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: vec!["GIT_CONFIG_NOSYSTEM".into()],
        environment_digest: "0".repeat(64),
        home: Some(home.to_str().unwrap().to_owned()),
        git_pager_disabled: false,
        pager_disabled: false,
        xdg_config_home: None,
        git_config_no_system: true,
        ..Default::default()
    };
    let project = home.join("org/app");
    evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        PathContext {
            home_dir: home.to_str(),
            cwd: project.to_str(),
            ..PathContext::default()
        },
        Some(&environment),
    )
}

const HARNESSES: [&str; 4] = ["omp", "zcode", "claude-code", "codex"];

#[test]
fn source_glob_reads_check_every_match_before_ignoring_a_keyword() {
    let home = home();
    let src = home.join("org/app/src");
    std::fs::write(src.join("api_key_loader.py"), "def load(): pass").unwrap();
    for harness in HARNESSES {
        for command in [
            "wc -l src/secrets_*.ts",
            "head -n 1 src/password-*.tsx | wc -c",
            "cat src/api_key_*.py && wc --lines src/secrets_*.ts",
        ] {
            let result = classify(&home, harness, command);
            assert_eq!(
                result.decision, "allow",
                "{command}: {}",
                result.reason_code
            );
        }
    }
    // A credential directory keeps its screen even for a source extension.
    let protected = "cat src/auth/api_key_*.py && wc --lines src/secrets_*.ts";
    assert_ne!(classify(&home, "omp", protected).decision, "allow");
    std::os::unix::fs::symlink("../.env", src.join("secrets_link.ts")).unwrap();
    std::fs::write(src.join("password-data.txt"), "sample").unwrap();
    for command in [
        "wc -l src/secrets_*.ts",
        "cat src/password-*",
        "cat src/api_key_*.py .env",
        "head src/password-*.tsx && cat .env",
    ] {
        assert_ne!(
            classify(&home, "codex", command).decision,
            "allow",
            "{command}"
        );
    }
}

#[test]
fn git_reads_of_credential_named_sources_proceed() {
    let home = home();
    for harness in HARNESSES {
        for command in [
            "cat src/password-reset-email.tsx",
            "git show HEAD:src/password-reset-email.tsx",
            "git show HEAD~0:src/secrets_manager.ts",
            "git show :src/password-reset-email.tsx",
            "git --no-pager show HEAD:src/auth/api_key_loader.py",
            "git log -p -3 -- src/password-reset-email.tsx",
            "git log --oneline -- src/secrets_manager.ts",
            "git diff HEAD -- src/auth/api_key_loader.py",
            "git diff -- src/secrets_manager.ts",
            "git cat-file -p HEAD:src/secrets_manager.ts",
            "git show HEAD:src/secrets_manager.ts | head -40",
            "git -C ../api show HEAD:src/password-reset-email.tsx",
            "git -C ../api log -p -1 -- src/secrets_manager.ts",
        ] {
            let result = classify(&home, harness, command);
            assert_eq!(
                result.decision, "allow",
                "{harness}: {command}: {}",
                result.reason_code
            );
        }
    }
}

#[test]
fn credential_files_globs_and_helpers_keep_their_review() {
    let home = home();
    for harness in ["omp", "claude-code", "codex"] {
        for command in [
            "git show HEAD:.env",
            "git show HEAD:config/credentials.json",
            "git log -p -- config/credentials.json",
            "git diff HEAD -- .env",
            "git log -p -- src/secrets_manager.ts .env",
            "git log -p -- '*secret*'",
            "git -c core.pager=x show HEAD:src/password-reset-email.tsx",
            "GIT_PAGER=less git show HEAD:src/password-reset-email.tsx",
            "git show HEAD:src/password-reset-email.tsx -- .env",
        ] {
            let result = classify(&home, harness, command);
            assert_ne!(result.decision, "allow", "{harness}: {command}");
        }
    }
}
