//! `>&2`, `>& file` and `>| file` are the same redirects as `2>&1`,
//! `&> file` and `> file` in other spellings, so they ask no more.

use crate::git_helper_fixture as fixture;
use fixture::*;
use serde_json::json;

fn workspace(label: &str) -> (std::path::PathBuf, std::path::PathBuf, FixtureCleanup) {
    let root = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "guard-redirect-spellings-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let app = home.join("Code/app");
    for (file, text) in [
        ("README.md", "fixture\n"),
        ("docs/guide.md", "fixture\n"),
        (".env", "SAMPLE_VALUE=fixture\n"),
    ] {
        let path = app.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    std::fs::write(home.join(".bashrc"), "").unwrap();
    let home = canonical_spelling(home);
    let app = home.join("Code/app");
    (home, app, cleanup)
}

fn action(home: &std::path::Path, cwd: &std::path::Path, harness: &str, command: &str) -> String {
    let controls = github_controls("default");
    evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&controls),
        None,
        home.to_str(),
        cwd.to_str(),
    )
    .minimum_action
}

/// Each spelling beside the plain one it stands for.
const SAME: &[(&str, &str)] = &[
    ("echo checking >&2", "echo checking 2>&1"),
    ("echo checking 1>&2", "echo checking 2>&1"),
    ("echo checking >&1", "echo checking 2>&1"),
    ("echo checking>&2", "echo checking 2>&1"),
    ("echo checking >&2; ls docs", "echo checking 2>&1; ls docs"),
    (
        "test -f README.md || echo missing >&2",
        "test -f README.md || echo missing 2>&1",
    ),
    ("ls docs >&2 | head -3", "ls docs 2>&1 | head -3"),
    ("ls docs >&/dev/null", "ls docs &>/dev/null"),
    ("ls docs >& /dev/null", "ls docs &> /dev/null"),
    ("ls docs >& listing.txt", "ls docs &> listing.txt"),
    ("ls docs >&listing.txt", "ls docs &>listing.txt"),
    ("ls docs >| listing.txt", "ls docs > listing.txt"),
    ("ls docs >|listing.txt", "ls docs >listing.txt"),
    ("ls docs 1>| listing.txt", "ls docs 1> listing.txt"),
    ("ls docs 2>| errors.txt", "ls docs 2> errors.txt"),
];

const REVIEWED: &[&str] = &[
    // The command or the file it names is the risk, however it is spelled.
    "cat .env >&2",
    "cat .env >& listing.txt",
    "rm -rf docs >&2",
    "rm -rf ~ >&2",
    "echo hi >& ~/.bashrc",
    "echo hi >| ~/.bashrc",
    "echo hi >& .env",
    "echo hi >| .env",
    "echo hi >| .git/hooks/pre-commit",
    "echo hi >& ../outside.txt",
    "echo hi >| ../outside.txt",
    "curl -fsS https://files.example.test/a.sh >| a.sh",
    "echo 'rm -rf docs' >&1 | sh",
    "echo hi >&2; rm -rf docs",
    // Closing or moving a descriptor lets a later file take its number, and a
    // process substitution runs a program.
    "echo hi >&-",
    "echo hi 2>&-",
    "echo hi >&2-",
    "echo hi >&3",
    "echo hi >& >(sh)",
    "echo hi >| $FILE",
    "echo hi >& $FILE",
];

#[test]
fn another_spelling_of_a_redirect_asks_no_more_than_the_plain_one() {
    let (home, app, _cleanup) = workspace("allow");
    let mut asked = Vec::new();
    for harness in ["claude-code", "codex", "omp"] {
        for (spelled, plain) in SAME {
            for command in [spelled, plain] {
                let action = action(&home, &app, harness, command);
                if action != "allow" {
                    asked.push(format!("{harness}: {action}: {command}"));
                }
            }
        }
    }
    assert!(asked.is_empty(), "{asked:#?}");
}

#[test]
fn a_redirect_spelling_hides_neither_the_command_nor_its_target() {
    let (home, app, _cleanup) = workspace("review");
    let mut allowed = Vec::new();
    for harness in ["claude-code", "codex", "omp"] {
        for command in REVIEWED {
            if action(&home, &app, harness, command) == "allow" {
                allowed.push(format!("{harness}: {command}"));
            }
        }
    }
    assert!(allowed.is_empty(), "{allowed:#?}");
}
