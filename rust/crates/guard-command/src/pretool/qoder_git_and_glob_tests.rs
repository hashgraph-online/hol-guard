#![cfg(unix)]

use crate::pretool::evaluate_pre_tool_envelope_with_context;
use guard_contracts::GuardExecutionEnvironmentV1;
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);
const UNIX_PATH: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin";

fn gpg_on_unix_path() -> bool {
    UNIX_PATH
        .split(':')
        .any(|dir| Path::new(dir).join("gpg").is_file())
}

struct RepoFixture {
    root: PathBuf,
    home: PathBuf,
    repo: PathBuf,
}

impl RepoFixture {
    fn new(name: &str) -> Self {
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!(
                "guard-qoder-git-glob-{name}-{}-{nonce}",
                std::process::id()
            ));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let repo = home.join("sample-app");
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::create_dir_all(repo.join("scripts")).unwrap();
        fs::write(repo.join("src/widget.ts"), "export const widget = 1;\n").unwrap();
        fs::write(repo.join("scripts/check.sh"), "#!/bin/sh\necho ok\n").unwrap();
        fs::write(repo.join("README.md"), "# Sample\n").unwrap();

        let git = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(&repo)
                .env("HOME", &home)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-q"]);
        git(&["config", "user.name", "Sample Dev"]);
        git(&["config", "user.email", "dev@example.com"]);
        git(&["add", "README.md", "src/widget.ts", "scripts/check.sh"]);
        git(&["commit", "-q", "-m", "init"]);

        Self {
            root: fs::canonicalize(&root).unwrap(),
            home: fs::canonicalize(&home).unwrap(),
            repo: fs::canonicalize(&repo).unwrap(),
        }
    }

    fn env(&self) -> GuardExecutionEnvironmentV1 {
        GuardExecutionEnvironmentV1 {
            home: Some(self.home.to_string_lossy().into_owned()),
            path: UNIX_PATH.to_owned(),
            environment_digest: "0".repeat(64),
            git_config_no_system: true,
            environment_names: vec![
                "HOME".to_owned(),
                "PATH".to_owned(),
                "GIT_CONFIG_NOSYSTEM".to_owned(),
            ],
            ..Default::default()
        }
    }

    fn eval(
        &self,
        harness: &str,
        tool_name: &str,
        tool_input: serde_json::Value,
    ) -> guard_contracts::PreToolResultV1 {
        let env = self.env();
        let controls = crate::pretool::workspace_contained_tests::controls();
        crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
            harness,
            "PreToolUse",
            &json!({
                "hook_event_name": "PreToolUse",
                "tool_name": tool_name,
                "tool_input": tool_input,
                "cwd": self.repo.to_string_lossy(),
            }),
            Some(&controls),
            None,
            crate::pretool::PathContext {
                home_dir: self.home.to_str(),
                cwd: self.repo.to_str(),
                ..Default::default()
            },
            Some(&env),
        )
    }
}

impl Drop for RepoFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn git_commit_with_safe_signingkey_uid_or_hex_id_allows_and_unsafe_values_review() {
    let f = RepoFixture::new("signingkey");
    let hex_key = ["5D2E", "8B41", "C06F", "7A93"].concat();
    let bad_token = ["Xq7v", "R2mK", "9pL4", "wT8n", "B3cZ", "6hJ1"].concat();

    let commands = [
        "git -c user.name=sample -c user.email=dev@example.com -c user.signingkey=123456+dev@users.noreply.github.com commit -m \"fix(ui): adjust layout\" -m \"Keep sheet inside bounds.\"".to_owned(),
        format!(
            "git -c user.name=sample -c user.email=dev@example.com -c user.signingkey={hex_key} commit -m \"fix(ui): adjust layout\""
        ),
        "git -c user.name=\"Sample Dev\" -c user.email=dev@example.com -c user.signingkey=123456+dev@users.noreply.github.com commit -m \"$(cat <<'EOF'\nfix(ui): keep `modal` inside [bounds]\n\nSecond paragraph.\nEOF\n)\"".to_owned(),
    ];

    for command in &commands {
        for harness in ["qoder", "claude-code"] {
            let result = f.eval(harness, "Bash", json!({"command": command}));
            assert!(
                result.minimum_action == "allow"
                    || result.reason_code == "native_workspace_containment_required",
                "{harness} should not ask for review on `{command}`, got {result:?}"
            );
        }
        // Muse cannot route a call into the box (ADR 0028), so its answer is
        // the one `git_local_writes` settles on its own.
        let direct = f.eval("muse", "bash", json!({"command": command}));
        assert_eq!(
            direct.minimum_action, "allow",
            "git_local_writes should allow `{command}` directly, got {direct:?}"
        );
    }

    // Explicit `-S` and configured `commit.gpgsign=true` both need the user's
    // keyring and must bypass the scratch-home sandbox. When `gpg` is installed
    // on UNIX_PATH, `git_local_writes` settles them directly at allow.
    let signed_commands = [
        format!(
            "git -c user.name=sample -c user.email=dev@example.com -c user.signingkey={hex_key} commit -S -m \"fix(ui): adjust layout\""
        ),
        "git -c user.name=sample -c user.email=dev@example.com -c user.signingkey=123456+dev@users.noreply.github.com commit -S -m \"fix(ui): adjust layout\"".to_owned(),
    ];
    for signed in &signed_commands {
        let result = f.eval("qoder", "Bash", json!({"command": signed}));
        assert_ne!(
            result.reason_code, "native_workspace_containment_required",
            "signed commit `{signed}` must not enter scratch-home sandbox: {result:?}"
        );
        if gpg_on_unix_path() {
            assert_eq!(
                result.minimum_action, "allow",
                "signed commit `{signed}` should allow directly, got {result:?}"
            );
        }
    }

    fs::write(f.home.join(".gitconfig"), "[commit]\n\tgpgsign = true\n").unwrap();
    let cfg_signed = f.eval(
        "qoder",
        "Bash",
        json!({"command": "git commit -m \"fix(ui): signed by config\""}),
    );
    assert_ne!(
        cfg_signed.reason_code, "native_workspace_containment_required",
        "commit.gpgsign=true must not enter scratch-home sandbox: {cfg_signed:?}"
    );
    if gpg_on_unix_path() {
        assert_eq!(
            cfg_signed.minimum_action, "allow",
            "commit.gpgsign=true should allow directly when gpg is trusted: {cfg_signed:?}"
        );
    }
    let cfg_disabled = f.eval(
        "qoder",
        "Bash",
        json!({"command": "git -c commit.gpgsign=false commit -m \"fix(ui): unsigned override\""}),
    );
    assert_ne!(cfg_disabled.minimum_action, "allow", "{cfg_disabled:?}");
    let _ = fs::remove_file(f.home.join(".gitconfig"));

    let inline_gpgsign = f.eval(
        "qoder",
        "Bash",
        json!({"command": "git -c commit.gpgsign=true commit -m \"fix(ui): inline gpgsign\""}),
    );
    assert_ne!(
        inline_gpgsign.reason_code, "native_workspace_containment_required",
        "inline -c commit.gpgsign=true must not enter scratch-home sandbox: {inline_gpgsign:?}"
    );

    let unsafe_commands = [
        "git -c user.signingkey=~/.ssh/id_rsa commit -S -m \"fix(ui): x\"".to_owned(),
        "git -c user.signingkey=/etc/passwd commit -S -m \"fix(ui): x\"".to_owned(),
        "git -c user.signingkey=key::ssh-ed25519 commit -S -m \"fix(ui): x\"".to_owned(),
        format!("git -c user.signingkey={bad_token} commit -S -m \"fix(ui): x\""),
        "git -c core.hooksPath=/tmp/hooks commit -S -m \"$(cat <<'EOF'\nhi\nEOF\n)\"".to_owned(),
    ];
    for unsafe_cmd in &unsafe_commands {
        let result = f.eval("qoder", "Bash", json!({"command": unsafe_cmd}));
        assert_eq!(
            result.minimum_action, "review",
            "unsafe `{unsafe_cmd}` must keep review: {result:?}"
        );
    }
}

#[test]
fn git_verify_commit_allows_with_trusted_gpg_and_reviews_repo_gpg_override() {
    let f = RepoFixture::new("verify-commit");

    for command in [
        "git verify-commit HEAD",
        "git verify-commit --raw HEAD",
        "git verify-tag v1.0",
    ] {
        let result = f.eval("qoder", "Bash", json!({"command": command}));
        assert_eq!(
            result.minimum_action, "allow",
            "`{command}` should allow when gpg settings are user/system trusted: {result:?}"
        );
    }

    let unknown_opt = f.eval(
        "qoder",
        "Bash",
        json!({"command": "git verify-commit --format=%H HEAD"}),
    );
    assert_ne!(unknown_opt.minimum_action, "allow", "{unknown_opt:?}");

    let status = Command::new("git")
        .args(["config", "gpg.program", "/bin/true"])
        .current_dir(&f.repo)
        .env("HOME", &f.home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .unwrap();
    assert!(status.success());

    let local_override = f.eval(
        "qoder",
        "Bash",
        json!({"command": "git verify-commit HEAD"}),
    );
    assert_ne!(
        local_override.minimum_action, "allow",
        "repo-local gpg.program must keep review: {local_override:?}"
    );
}

#[test]
fn glob_literal_directory_prefix_narrows_away_from_root_secret_without_widening_secret_dirs() {
    let f = RepoFixture::new("glob-prefix");
    fs::write(f.repo.join(".env"), "API_TOKEN=synthetic_not_real\n").unwrap();

    for harness in ["qoder", "claude-code"] {
        let root_glob = evaluate_pre_tool_envelope_with_context(
            harness,
            "PreToolUse",
            &json!({"hook_event_name": "PreToolUse", "tool_name": "Glob", "tool_input": {"pattern": "**/*"}}),
            None,
            None,
            f.home.to_str(),
            f.repo.to_str(),
        );
        // A glob prints names only, so a root `.env` beside the sources is
        // listed like any other workspace file; reading it stays gated.
        assert_eq!(
            root_glob.minimum_action, "allow",
            "{harness} root glob: {root_glob:?}"
        );

        let narrowed_src = evaluate_pre_tool_envelope_with_context(
            harness,
            "PreToolUse",
            &json!({"hook_event_name": "PreToolUse", "tool_name": "Glob", "tool_input": {"pattern": "src/**/*.ts"}}),
            None,
            None,
            f.home.to_str(),
            f.repo.to_str(),
        );
        assert_eq!(
            narrowed_src.minimum_action, "allow",
            "{harness} src glob: {narrowed_src:?}"
        );

        let narrowed_scripts = evaluate_pre_tool_envelope_with_context(
            harness,
            "PreToolUse",
            &json!({"hook_event_name": "PreToolUse", "tool_name": "Glob", "tool_input": {"pattern": "scripts/**/*check*"}}),
            None,
            None,
            f.home.to_str(),
            f.repo.to_str(),
        );
        assert_eq!(
            narrowed_scripts.minimum_action, "allow",
            "{harness} scripts glob: {narrowed_scripts:?}"
        );
    }

    fs::write(f.repo.join("src/.env"), "API_TOKEN=synthetic_inner\n").unwrap();
    let secret_inside = evaluate_pre_tool_envelope_with_context(
        "qoder",
        "PreToolUse",
        &json!({"hook_event_name": "PreToolUse", "tool_name": "Glob", "tool_input": {"pattern": "src/**/*"}}),
        None,
        None,
        f.home.to_str(),
        f.repo.to_str(),
    );
    // Glob returns names only, and `*.ts` never names the `.env` beside the
    // sources, so the listing reveals nothing the file holds.
    assert_eq!(secret_inside.minimum_action, "allow", "{secret_inside:?}");

    fs::create_dir_all(f.repo.join(".hidden")).unwrap();
    fs::write(f.repo.join(".hidden/note.txt"), "note\n").unwrap();
    let hidden_prefix = evaluate_pre_tool_envelope_with_context(
        "qoder",
        "PreToolUse",
        &json!({"hook_event_name": "PreToolUse", "tool_name": "Glob", "tool_input": {"pattern": ".hidden/**/*"}}),
        None,
        None,
        f.home.to_str(),
        f.repo.to_str(),
    );
    // A hidden folder inside the workspace lists the names `find` already
    // gets there; the walk still refuses links out and credential folders.
    assert_eq!(hidden_prefix.minimum_action, "allow", "{hidden_prefix:?}");
}

fn glob(f: &RepoFixture, harness: &str, cwd: &Path, input: serde_json::Value) -> String {
    evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"hook_event_name": "PreToolUse", "tool_name": "Glob", "tool_input": input}),
        None,
        None,
        f.home.to_str(),
        cwd.to_str(),
    )
    .minimum_action
}

#[test]
fn a_repository_glob_lists_names_whatever_the_git_folder_holds() {
    let f = RepoFixture::new("glob-git-folder");
    fs::create_dir_all(f.repo.join(".github/workflows")).unwrap();
    fs::write(f.repo.join(".github/workflows/ci.yml"), "on: push\n").unwrap();
    fs::write(
        f.repo.join(".github/PULL_REQUEST_TEMPLATE.md"),
        "## Summary\n",
    )
    .unwrap();
    // A tracked branch whose name holds a credential word puts that word in
    // `.git/config`, which a content search must still refuse to read.
    let status = Command::new("git")
        .args([
            "config",
            "branch.fix/rotate-token-cache.merge",
            "refs/heads/main",
        ])
        .current_dir(&f.repo)
        .env("HOME", &f.home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .unwrap();
    assert!(status.success());
    // A package linked in from outside the checkout, as `npm link` leaves it,
    // keeps a repository-wide walk from proving the whole tree.
    fs::create_dir_all(f.root.join("shared-lib")).unwrap();
    fs::create_dir_all(f.repo.join("node_modules")).unwrap();
    std::os::unix::fs::symlink(
        f.root.join("shared-lib"),
        f.repo.join("node_modules/shared-lib"),
    )
    .unwrap();
    let neighbour = f.home.join("notes-app");
    fs::create_dir_all(&neighbour).unwrap();
    let repo = f.repo.to_str().unwrap();

    for harness in ["claude-code", "qoder"] {
        for pattern in [
            ".github/workflows/ci*.yml",
            ".github/*TEMPLATE*",
            ".github/**/*",
        ] {
            let action = glob(&f, harness, &f.repo, json!({"pattern": pattern}));
            assert_eq!(action, "allow", "{harness} {pattern}");
        }
        // From a neighbouring workspace the listing walk proves the checkout,
        // and it lists names only, so the git folder's settings never print.
        for pattern in ["src/*.ts", "**/*.md"] {
            let input = json!({"pattern": pattern, "path": repo});
            assert_eq!(
                glob(&f, harness, &neighbour, input),
                "allow",
                "{harness} {pattern}"
            );
        }
    }

    // A selected credential file still fails the listing, and so does a link
    // out of the checkout that the pattern reaches.
    fs::create_dir_all(f.repo.join(".aws")).unwrap();
    fs::write(f.repo.join(".aws/credentials"), "[default]\n").unwrap();
    std::os::unix::fs::symlink(&f.root, f.repo.join(".github/outside")).unwrap();
    for harness in ["claude-code", "qoder"] {
        for pattern in [".aws/*", ".github/outside/*", ".github/**/*"] {
            let action = glob(&f, harness, &f.repo, json!({"pattern": pattern}));
            assert_ne!(action, "allow", "{harness} {pattern}");
        }
    }
}
