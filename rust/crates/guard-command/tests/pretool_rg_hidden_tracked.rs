//! `rg --hidden` over a checkout whose hidden files are all committed.
//!
//! Agents search with `rg -n --hidden --glob '!.git' NAME .` so a rename also
//! reaches `.github/` workflows and dotfile configuration. A hidden file can
//! be a local secret, so `--hidden` kept the read review outright. When every
//! hidden file the search reaches is a small committed file the secret
//! detector finds clean, and `.git` itself is excluded, the search reaches
//! nothing a plain search could not print through `git show`, and it runs in
//! the workspace sandbox. An untracked hidden file, a credential-shaped
//! committed one, or a search into `.git` keeps the review.
#![cfg(unix)]
use crate::git_helper_fixture as fixture;
use fixture::*;
use serde_json::json;

const CONTAINED: &str = "native_workspace_containment_required";

fn verdict(home: &std::path::Path, cwd: &std::path::Path, command: &str) -> (String, String) {
    let controls = local_admin_controls(Vec::new());
    let result = evaluate_pre_tool_envelope_with_context(
        "codex",
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&controls),
        None,
        home.to_str(),
        cwd.to_str(),
    );
    (result.minimum_action, result.reason_code)
}

fn write(root: &std::path::Path, relative: &str, text: &str) {
    let path = root.join(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[test]
fn a_hidden_search_over_committed_dotfiles_runs_in_the_sandbox() {
    if !guard_command::pretool::workspace_sandbox_available() {
        return;
    }
    let root = std::env::temp_dir().join(format!("guard rg hidden {}", std::process::id()));
    let _cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let repository = root.join("repository");
    for directory in [&home, &repository] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let home = home.canonicalize().unwrap();
    let repository = repository.canonicalize().unwrap();
    git(&home, &repository, &["init", "--quiet"]);
    write(
        &repository,
        "src/app.py",
        "def format_name(value):\n    return value\n",
    );
    write(
        &repository,
        ".github/workflows/ci.yml",
        "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
    );
    write(&repository, ".gitignore", "build/\n.venv/\n");
    write(&repository, ".pre-commit-config.yaml", "repos: []\n");
    git(&home, &repository, &["add", "-A"]);
    git(
        &home,
        &repository,
        &[
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.test",
            "commit",
            "--quiet",
            "-m",
            "init",
        ],
    );
    // Ignored hidden content ripgrep skips even with `--hidden`.
    write(&repository, ".venv/lib/site.py", "TOKEN = 'x'\n");
    write(&repository, "build/.cache", "x\n");

    for command in [
        "rg -n --hidden --glob '!.git' format_name .",
        "rg -n --hidden -g '!.git/**' format_name",
        "rg -n --hidden --glob '!.git' format_name . || true",
    ] {
        assert_eq!(
            verdict(&home, &repository, command),
            ("sandbox-required".to_owned(), CONTAINED.to_owned()),
            "{command}"
        );
    }
    for command in [
        // `.git` is not excluded, so its configuration is searched too.
        "rg -n --hidden format_name .",
        // Ignore files no longer apply.
        "rg -n --hidden --no-ignore --glob '!.git' format_name .",
        "rg -n -uu --glob '!.git' format_name .",
    ] {
        assert_ne!(
            verdict(&home, &repository, command).1,
            CONTAINED,
            "{command}"
        );
    }
    // ripgrep follows a link and searches a file named as an operand, ignored
    // or not; the walk reads neither.
    std::os::unix::fs::symlink(repository.join(".venv"), repository.join("lnk")).unwrap();
    for command in [
        "rg -n --hidden --glob '!.git' TOKEN lnk",
        "rg -n --hidden --glob '!.git' TOKEN .venv/lib/site.py",
    ] {
        assert_ne!(
            verdict(&home, &repository, command).1,
            CONTAINED,
            "{command}"
        );
    }

    // An untracked hidden file may be a local secret.
    write(&repository, ".env.local", "API_TOKEN=local\n");
    assert_ne!(
        verdict(
            &home,
            &repository,
            "rg -n --hidden --glob '!.git' format_name ."
        )
        .1,
        CONTAINED
    );
}
