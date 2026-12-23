//! `cd ~/Code/token-service && grep -rn export .` from another checkout.
//!
//! The folder a repository is checked out in is named for its service, and a
//! session started in that folder searched it without review. Entering it
//! with `cd` from a sibling checkout was held for the folder name alone. A
//! folder named for a store (`prod-secrets`) or hidden (`.token-service`)
//! keeps its review.
use super::{controls, evidence};
use std::path::{Path, PathBuf};

fn committed_checkout(dir: &Path) {
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("README.md"), "# demo\n").unwrap();
    std::fs::write(dir.join("src/index.ts"), "export const one = 1;\n").unwrap();
    for args in [
        vec!["init", "-q"],
        vec!["add", "."],
        vec![
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.test",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "init",
        ],
    ] {
        let status = std::process::Command::new("git")
            .args(&args)
            .current_dir(dir)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_AUTHOR_NAME")
            .env_remove("GIT_AUTHOR_EMAIL")
            .env_remove("GIT_COMMITTER_NAME")
            .env_remove("GIT_COMMITTER_EMAIL")
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    }
}

fn fixture_home(names: &[&str]) -> (PathBuf, PathBuf) {
    // The system temporary folder on Windows; `/tmp` elsewhere, which is not
    // the user's private temporary folder the cd proof treats as home.
    let base = if cfg!(windows) {
        std::env::temp_dir()
    } else {
        PathBuf::from("/tmp")
    };
    let root = base.join(format!("guard-checkout-cd-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for name in names.iter().chain(&["workspace"]) {
        committed_checkout(&root.join("home/Code").join(name));
    }
    (
        root.clone(),
        plain(root.join("home").canonicalize().unwrap()),
    )
}

/// A canonical Windows path starts `\\?\`, which no command or hook carries.
fn plain(path: PathBuf) -> PathBuf {
    let text = path.display().to_string();
    text.strip_prefix(r"\\?\")
        .map(PathBuf::from)
        .unwrap_or(path)
}

/// The path as a shell command spells it: forward slashes on every host,
/// which Bash on Windows reads as the same folder.
fn slashed(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

fn decision(home: &Path, command: &str) -> String {
    let cwd = home.join("Code/workspace");
    let result = crate::pretool::evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls()),
        None,
        home.to_str(),
        cwd.to_str(),
    );
    evidence(&result)
}

#[test]
fn a_cd_into_a_checkout_named_for_its_service_reads_like_any_checkout() {
    let services = ["token-service", "auth-server", "password-reset"];
    let held = ["prod-secrets", ".token-service"];
    let names: Vec<&str> = services.iter().chain(&held).copied().collect();
    let (root, home) = fixture_home(&names);
    let tails = ["grep -rn export .", "find . -name \"*.ts\"", "ls -R"];
    for name in services {
        for tail in tails {
            let command = format!("cd {}/Code/{name} && {tail}", slashed(&home));
            let outcome = decision(&home, &command);
            assert!(
                outcome.starts_with("native_exact_safe_command"),
                "{command}: {outcome}"
            );
        }
    }
    for name in held {
        for tail in tails {
            let command = format!("cd {}/Code/{name} && {tail}", slashed(&home));
            let outcome = decision(&home, &command);
            assert!(
                !outcome.starts_with("native_exact_safe_command"),
                "{command}: {outcome}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}
